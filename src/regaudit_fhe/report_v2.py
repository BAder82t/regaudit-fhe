"""``regaudit-fhe.report.v2`` envelope.

Differences from ``report.v1`` (which is unchanged and still verifiable):

* The signed body carries the complete security identity: ``issuer``,
  ``key_id``, ``public_key_fingerprint``, ``deployment_id``, ``audit_run_id``,
  an optional ``audience`` and optional ``model_commitment`` /
  ``dataset_commitment``. In v1 ``key_id`` and the public key lived in the
  unsigned receipt.
* Signing is domain separated: the signature is over
  ``SIGN_DOMAIN || canonical_bytes(signed_body)``, so a v2 signature can never
  validate as a v1 signature and vice versa.
* Canonicalisation uses the strict policy in :mod:`regaudit_fhe.canonical`.
* Unknown fields anywhere in the envelope structure are refused.
* Timestamp evidence (``timestamps``, a list) stays outside the signed body and
  binds the **sealed digest**: a domain-separated hash of the signed body, the
  signature and (via the body) the signer-key identity.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import re
import uuid
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from dataclasses import fields as dataclass_fields
from datetime import datetime, timezone
from typing import Any

import numpy as np

from ._keys import spki_fingerprint
from ._messages import shorten
from ._time import parse_rfc3339
from .canonical import (
    MAX_INPUT_BYTES,
    CanonicalError,
    canonical_bytes,
    check_value,
    decode_canonical_b64,
    loads_strict,
)
from .reports import (
    LIB_VERSION,
    SIGNATURE_ALG,
    AuditEnvelope,
    KeyProvider,
    ParameterSet,
    _to_jsonable,
    parameter_set_to_sign,
    sha256_hex,
    signable_result,
)
from .schemas import PRIMITIVES, STATEMENT_PRIMITIVES

SCHEMA_V2 = "regaudit-fhe.report.v2"
SCHEMA_V1 = "regaudit-fhe.report.v1"
SIGN_DOMAIN = b"regaudit-fhe/report/v2/sign\x00"
SEAL_DOMAIN = b"regaudit-fhe/sealed-envelope/v2\x00"

# Used with fullmatch: with match, "$" also accepts a final "\n", and a signed "<digest>\n" verified as TRUSTED.
_HEX64 = re.compile(r"[a-f0-9]{64}")
_SEMVER = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.]+)?")
_MAX_IDENT = 256

_BODY_REQUIRED = (
    "schema",
    "schema_version",
    "algorithm_version",
    "primitive",
    "backend",
    "parameter_set",
    "parameter_set_hash",
    "regulations",
    "result",
    "input_commitments",
    "depth_budget",
    "issued_at",
    "issuer",
    "key_id",
    "public_key_fingerprint",
    "deployment_id",
    "audit_run_id",
    "trust_policy_version",
)
_BODY_OPTIONAL = ("audience", "model_commitment", "dataset_commitment", "dp")
_OUTER = ("receipt", "timestamps")
_RECEIPT_KEYS = frozenset({"sha256", "signature_alg", "signature_b64", "public_key_pem"})
_TIMESTAMP_KEYS = frozenset({"issuer", "token_b64", "issued_at"})


class EnvelopeFormatError(ValueError):
    """The envelope does not conform to its declared format.

    ``code`` is one of ``BAD_SCHEMA``, ``UNKNOWN_FIELD``, ``MISSING_FIELD``,
    ``BAD_TYPE`` or ``BAD_VALUE``. The message is bounded in length.
    """

    def __init__(self, code: str, message: str) -> None:
        super().__init__(shorten(f"{code}: {message}"))
        self.code = code


# ---------------------------------------------------------------------------
# Small validators
# ---------------------------------------------------------------------------


def _is_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _ident(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    if not value or len(value) > _MAX_IDENT:
        raise EnvelopeFormatError("BAD_VALUE", f"{name} must be 1..{_MAX_IDENT} characters")
    return value


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    if not _HEX64.fullmatch(value):
        raise EnvelopeFormatError("BAD_VALUE", f"{name} must be 64 lowercase hex characters")
    return value


def _timestamp_str(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    try:
        parse_rfc3339(value)
    except ValueError as exc:
        raise EnvelopeFormatError("BAD_VALUE", f"{name}: {exc}") from exc
    return value


def _commitment(value: Any, name: str) -> dict[str, str]:
    if not isinstance(value, dict):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an object")
    extra = set(value) - {"name", "sha256"}
    if extra:
        raise EnvelopeFormatError("UNKNOWN_FIELD", f"{name}: unknown field(s) {sorted(extra)}")
    if set(value) != {"name", "sha256"}:
        raise EnvelopeFormatError("MISSING_FIELD", f"{name} requires name and sha256")
    return {"name": _ident(value["name"], f"{name}.name"), "sha256": _hex64(value["sha256"], name)}


def _audience(value: Any) -> list[str]:
    if not isinstance(value, list):
        raise EnvelopeFormatError("BAD_TYPE", "audience must be a list")
    if not value:
        raise EnvelopeFormatError("BAD_VALUE", "audience must not be empty when present")
    out = [_ident(v, "audience entry") for v in value]
    if len(set(out)) != len(out):
        raise EnvelopeFormatError("BAD_VALUE", "audience entries must be unique")
    return out


def _uuid(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    try:
        canonical = str(uuid.UUID(value))
    except ValueError as exc:
        raise EnvelopeFormatError("BAD_VALUE", f"{name} is not a UUID") from exc
    if canonical != value:
        raise EnvelopeFormatError("BAD_VALUE", f"{name} must be a lowercase hyphenated UUID")
    return value


def public_key_fingerprint(pem: str) -> str:
    """SHA-256 (lowercase hex) of the SubjectPublicKeyInfo DER of a PEM Ed25519 key."""
    try:
        return spki_fingerprint(pem)
    except ValueError as exc:
        raise EnvelopeFormatError("BAD_VALUE", str(exc)) from exc


# ---------------------------------------------------------------------------
# Envelope
# ---------------------------------------------------------------------------


@dataclass
class AuditEnvelopeV2:
    schema: str
    schema_version: str
    algorithm_version: str
    primitive: str
    backend: str
    parameter_set: dict[str, Any]
    parameter_set_hash: str
    regulations: list[str]
    result: dict[str, Any]
    input_commitments: list[dict[str, str]]
    depth_budget: dict[str, int]
    issued_at: str
    issuer: str
    key_id: str
    public_key_fingerprint: str
    deployment_id: str
    audit_run_id: str
    trust_policy_version: int
    receipt: dict[str, str]
    audience: list[str] | None = None
    model_commitment: dict[str, str] | None = None
    dataset_commitment: dict[str, str] | None = None
    dp: dict[str, Any] | None = None
    timestamps: list[dict[str, str]] = field(default_factory=list)

    # ----- signed / sealed byte strings -----------------------------------

    def signed_body(self) -> dict[str, Any]:
        """The exact object the signature covers (everything except the
        receipt and the timestamps)."""
        body = self.to_dict()
        for key in _OUTER:
            body.pop(key, None)
        return body

    def signing_input(self) -> bytes:
        """Domain-separated bytes that are hashed into the receipt and signed."""
        return SIGN_DOMAIN + canonical_bytes(self.signed_body())

    def sealed_digest(self) -> bytes:
        """Digest a timestamp or witness token must bind.

        Covers the canonical signed body, the signature and (through the
        body) the signer-key identity. Excludes the timestamps themselves and
        the embedded PEM, so attaching a token never changes what it binds.
        """
        sealed = {
            "signed_body": self.signed_body(),
            "signature_alg": self.receipt.get("signature_alg"),
            "signature_b64": self.receipt.get("signature_b64"),
        }
        return hashlib.sha256(SEAL_DOMAIN + canonical_bytes(sealed)).digest()

    # ----- serialisation ---------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "schema": self.schema,
            "schema_version": self.schema_version,
            "algorithm_version": self.algorithm_version,
            "primitive": self.primitive,
            "backend": self.backend,
            "parameter_set": copy.deepcopy(self.parameter_set),
            "parameter_set_hash": self.parameter_set_hash,
            "regulations": list(self.regulations),
            "result": copy.deepcopy(self.result),
            "input_commitments": [dict(c) for c in self.input_commitments],
            "depth_budget": dict(self.depth_budget),
            "issued_at": self.issued_at,
            "issuer": self.issuer,
            "key_id": self.key_id,
            "public_key_fingerprint": self.public_key_fingerprint,
            "deployment_id": self.deployment_id,
            "audit_run_id": self.audit_run_id,
            "trust_policy_version": self.trust_policy_version,
            "receipt": dict(self.receipt),
        }
        if self.audience is not None:
            out["audience"] = list(self.audience)
        if self.model_commitment is not None:
            out["model_commitment"] = dict(self.model_commitment)
        if self.dataset_commitment is not None:
            out["dataset_commitment"] = dict(self.dataset_commitment)
        if self.dp is not None:
            out["dp"] = copy.deepcopy(self.dp)
        if self.timestamps:
            out["timestamps"] = [dict(t) for t in self.timestamps]
        return out

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def with_timestamp(self, *, issuer: str, token: bytes, issued_at: datetime) -> AuditEnvelopeV2:
        """Return a copy with a timestamp token attached (outside the signature)."""
        if issued_at.tzinfo is None or issued_at.utcoffset() is None:
            raise ValueError("issued_at must be an aware datetime")
        entry = {
            "issuer": issuer,
            "token_b64": base64.b64encode(token).decode("ascii"),
            "issued_at": issued_at.isoformat(),
        }
        clone = copy.deepcopy(self)
        clone.timestamps = [*self.timestamps, entry]
        return clone

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> AuditEnvelopeV2:
        """Strictly parse a v2 envelope; any deviation raises
        :class:`EnvelopeFormatError`."""
        if not isinstance(data, Mapping):
            raise EnvelopeFormatError("BAD_TYPE", "envelope must be an object")
        if any(not isinstance(k, str) for k in data):
            raise EnvelopeFormatError("BAD_TYPE", "envelope keys must be strings")
        allowed = set(_BODY_REQUIRED) | set(_BODY_OPTIONAL) | set(_OUTER)
        unknown = set(data) - allowed
        if unknown:
            raise EnvelopeFormatError("UNKNOWN_FIELD", f"unknown field(s) {sorted(unknown)}")
        missing = [k for k in (*_BODY_REQUIRED, "receipt") if k not in data]
        if missing:
            raise EnvelopeFormatError("MISSING_FIELD", f"missing field(s) {missing}")

        if data["schema"] != SCHEMA_V2:
            raise EnvelopeFormatError("BAD_SCHEMA", f"schema must be {SCHEMA_V2!r}")
        if data["schema_version"] != SCHEMA_V2:
            raise EnvelopeFormatError("BAD_VALUE", "schema_version must equal schema")

        algorithm_version = data["algorithm_version"]
        if not isinstance(algorithm_version, str) or not _SEMVER.fullmatch(algorithm_version):
            raise EnvelopeFormatError("BAD_VALUE", "algorithm_version must be a semantic version")
        primitive = data["primitive"]
        if not isinstance(primitive, str) or primitive not in (*PRIMITIVES, *STATEMENT_PRIMITIVES):
            raise EnvelopeFormatError(
                "BAD_VALUE", f"primitive must be one of {[*PRIMITIVES, *STATEMENT_PRIMITIVES]}"
            )
        backend = _ident(data["backend"], "backend")

        parameter_set = data["parameter_set"]
        result = data["result"]
        dp = data.get("dp")
        for name, value in (("parameter_set", parameter_set), ("result", result)):
            if not isinstance(value, dict):
                raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an object")
        if "dp" in data and not isinstance(dp, dict):
            raise EnvelopeFormatError("BAD_TYPE", "dp must be an object when present")
        # Free-form signed content must obey the canonical policy (finite
        # numbers, string keys, valid Unicode, bounded depth) *before* it is
        # copied or signed; otherwise signing_input() could fail later.
        for name, value in (("parameter_set", parameter_set), ("result", result), ("dp", dp)):
            if value is None:
                continue
            try:
                check_value(value)
            except CanonicalError as exc:
                raise EnvelopeFormatError("BAD_VALUE", f"{name}: {exc}") from exc

        regulations = data["regulations"]
        if not isinstance(regulations, list) or not all(isinstance(r, str) for r in regulations):
            raise EnvelopeFormatError("BAD_TYPE", "regulations must be a list of strings")

        commitments = data["input_commitments"]
        if not isinstance(commitments, list):
            raise EnvelopeFormatError("BAD_TYPE", "input_commitments must be a list")
        input_commitments = [_commitment(c, "input_commitments entry") for c in commitments]

        depth = data["depth_budget"]
        if not isinstance(depth, dict):
            raise EnvelopeFormatError("BAD_TYPE", "depth_budget must be an object")
        if set(depth) - {"declared", "consumed"}:
            raise EnvelopeFormatError("UNKNOWN_FIELD", "depth_budget: unknown field")
        if set(depth) != {"declared", "consumed"}:
            raise EnvelopeFormatError("MISSING_FIELD", "depth_budget needs declared and consumed")
        for k, v in depth.items():
            if not _is_int(v) or not 0 <= v <= 6:
                raise EnvelopeFormatError("BAD_VALUE", f"depth_budget.{k} must be an int in 0..6")

        tpv = data["trust_policy_version"]
        if not _is_int(tpv) or tpv < 0:
            raise EnvelopeFormatError("BAD_VALUE", "trust_policy_version must be an int >= 0")

        receipt = data["receipt"]
        if not isinstance(receipt, dict):
            raise EnvelopeFormatError("BAD_TYPE", "receipt must be an object")
        if set(receipt) - _RECEIPT_KEYS:
            raise EnvelopeFormatError(
                "UNKNOWN_FIELD", f"receipt: unknown field(s) {sorted(set(receipt) - _RECEIPT_KEYS)}"
            )
        if set(receipt) != _RECEIPT_KEYS:
            raise EnvelopeFormatError("MISSING_FIELD", "receipt is missing field(s)")
        if receipt["signature_alg"] != SIGNATURE_ALG:
            raise EnvelopeFormatError("BAD_VALUE", f"signature_alg must be {SIGNATURE_ALG!r}")
        _hex64(receipt["sha256"], "receipt.sha256")
        _b64(receipt["signature_b64"], "receipt.signature_b64", length=64)
        if not isinstance(receipt["public_key_pem"], str) or not receipt["public_key_pem"]:
            raise EnvelopeFormatError("BAD_VALUE", "receipt.public_key_pem must be a string")

        raw_ts = data.get("timestamps", [])
        if not isinstance(raw_ts, list):
            raise EnvelopeFormatError("BAD_TYPE", "timestamps must be a list")
        timestamps: list[dict[str, str]] = []
        for item in raw_ts:
            if not isinstance(item, dict):
                raise EnvelopeFormatError("BAD_TYPE", "timestamps entry must be an object")
            if set(item) - _TIMESTAMP_KEYS:
                raise EnvelopeFormatError("UNKNOWN_FIELD", "timestamps entry: unknown field")
            if set(item) != _TIMESTAMP_KEYS:
                raise EnvelopeFormatError("MISSING_FIELD", "timestamps entry is missing field(s)")
            timestamps.append(
                {
                    "issuer": _ident(item["issuer"], "timestamps.issuer"),
                    "token_b64": _b64(item["token_b64"], "timestamps.token_b64"),
                    "issued_at": _timestamp_str(item["issued_at"], "timestamps.issued_at"),
                }
            )

        model_commitment = (
            _commitment(data["model_commitment"], "model_commitment")
            if "model_commitment" in data
            else None
        )
        if primitive in STATEMENT_PRIMITIVES:
            _check_statement(primitive, result, model_commitment, regulations, dp)

        return cls(
            schema=SCHEMA_V2,
            schema_version=SCHEMA_V2,
            algorithm_version=algorithm_version,
            primitive=primitive,
            backend=backend,
            parameter_set=copy.deepcopy(parameter_set),
            parameter_set_hash=_hex64(data["parameter_set_hash"], "parameter_set_hash"),
            regulations=list(regulations),
            result=copy.deepcopy(result),
            input_commitments=input_commitments,
            depth_budget={"declared": depth["declared"], "consumed": depth["consumed"]},
            issued_at=_timestamp_str(data["issued_at"], "issued_at"),
            issuer=_ident(data["issuer"], "issuer"),
            key_id=_ident(data["key_id"], "key_id"),
            public_key_fingerprint=_hex64(data["public_key_fingerprint"], "public_key_fingerprint"),
            deployment_id=_ident(data["deployment_id"], "deployment_id"),
            audit_run_id=_uuid(data["audit_run_id"], "audit_run_id"),
            trust_policy_version=tpv,
            receipt={k: receipt[k] for k in sorted(_RECEIPT_KEYS)},
            audience=_audience(data["audience"]) if "audience" in data else None,
            model_commitment=model_commitment,
            dataset_commitment=_commitment(data["dataset_commitment"], "dataset_commitment")
            if "dataset_commitment" in data
            else None,
            dp=copy.deepcopy(dp) if "dp" in data else None,
            timestamps=timestamps,
        )


def _check_statement(
    primitive: str,
    result: dict[str, Any],
    model_commitment: dict[str, str] | None,
    regulations: list[str],
    dp: Any,
) -> None:
    """Extra rules for issuer-statement primitives (``ai_run``)."""
    from .ai_run import validate_result  # local import: ai_run builds on this module

    checked = validate_result(result)
    if checked != result:
        raise EnvelopeFormatError("BAD_VALUE", "result is not in its normalised form")
    if model_commitment is not None and model_commitment != checked["subject"]:
        raise EnvelopeFormatError("BAD_VALUE", "model_commitment must equal the result subject")
    if regulations:
        raise EnvelopeFormatError("BAD_VALUE", "an issuer statement carries no regulation mapping")
    if dp is not None:
        raise EnvelopeFormatError("BAD_VALUE", "an issuer statement carries no dp block")


def _b64(value: Any, name: str, *, length: int | None = None) -> str:
    """Canonical standard-alphabet base64 only (see ``decode_canonical_b64``)."""
    if not isinstance(value, str) or not value:
        raise EnvelopeFormatError("BAD_VALUE", f"{name} must be a non-empty string")
    try:
        decode_canonical_b64(value, length=length)
    except ValueError as exc:
        raise EnvelopeFormatError("BAD_VALUE", f"{name}: {exc}") from exc
    return value


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------


def envelope_v2(
    primitive: str,
    report: Any,
    *,
    signer: KeyProvider,
    deployment_id: str,
    audit_run_id: str | None = None,
    audience: Sequence[str] | None = None,
    model_commitment: Mapping[str, str] | None = None,
    dataset_commitment: Mapping[str, str] | None = None,
    regulations: Iterable[str] | None = None,
    parameter_set: ParameterSet | None = None,
    input_commitments: Sequence[Mapping[str, str]] | None = None,
    depth_consumed: int = 6,
    dp: Mapping[str, Any] | None = None,
    trust_policy_version: int = 1,
    issued_at: datetime | None = None,
) -> AuditEnvelopeV2:
    """Build and sign a ``report.v2`` envelope.

    There is no ephemeral-signer default: v2 identity only means something if
    the caller names the key. The result is round-tripped through the strict
    parser, so this function cannot emit an envelope the verifier would refuse
    to read.

    ``regulations`` are labels the caller chooses, signed as given. Without them
    the report names no regulation. A label is not a finding of compliance.
    """
    params = parameter_set_to_sign(parameter_set)
    regs = list(regulations) if regulations is not None else []
    when = (issued_at or datetime.now(timezone.utc)).isoformat()
    body: dict[str, Any] = {
        "schema": SCHEMA_V2,
        "schema_version": SCHEMA_V2,
        "algorithm_version": LIB_VERSION,
        "primitive": primitive,
        "backend": params.backend,
        "parameter_set": params.to_dict(),
        "parameter_set_hash": params.hash(),
        "regulations": regs,
        "result": signable_result(primitive, report),
        "input_commitments": [dict(c) for c in (input_commitments or [])],
        "depth_budget": {"declared": 6, "consumed": int(depth_consumed)},
        "issued_at": when,
        "issuer": signer.issuer,
        "key_id": signer.key_id,
        "public_key_fingerprint": public_key_fingerprint(signer.public_key_pem()),
        "deployment_id": deployment_id,
        "audit_run_id": audit_run_id if audit_run_id is not None else str(uuid.uuid4()),
        "trust_policy_version": trust_policy_version,
    }
    if audience is not None:
        body["audience"] = list(audience)
    if model_commitment is not None:
        body["model_commitment"] = dict(model_commitment)
    if dataset_commitment is not None:
        body["dataset_commitment"] = dict(dataset_commitment)
    if dp is not None:
        body["dp"] = _to_jsonable(dict(dp))
    return sign_body_v2(body, signer)


def sign_body_v2(body: Mapping[str, Any], signer: KeyProvider) -> AuditEnvelopeV2:
    """Sign an assembled v2 signed body and return the envelope.

    The body is normalised to plain JSON types (tuples -> lists, numpy ->
    python) so that ``to_dict()``/``from_dict()`` round-trip exactly and the
    signed bytes are stable, then parsed strictly, so this cannot emit an
    envelope the verifier would refuse to read. Used by :func:`envelope_v2`
    and by the canonical test vectors.
    """
    plain = json.loads(canonical_bytes(_to_jsonable(dict(body))))
    unsigned = AuditEnvelopeV2.from_dict(
        {
            **plain,
            "receipt": {
                "sha256": "0" * 64,
                "signature_alg": SIGNATURE_ALG,
                "signature_b64": base64.b64encode(bytes(64)).decode("ascii"),
                "public_key_pem": signer.public_key_pem(),
            },
        }
    )
    signing_input = unsigned.signing_input()
    signature = signer.sign(signing_input)
    unsigned.receipt = {
        "sha256": sha256_hex(signing_input),
        "signature_alg": SIGNATURE_ALG,
        "signature_b64": base64.b64encode(signature).decode("ascii"),
        "public_key_pem": signer.public_key_pem(),
    }
    return unsigned


# ---------------------------------------------------------------------------
# Format dispatch
# ---------------------------------------------------------------------------


def parse_envelope(data: Mapping[str, Any] | str | bytes) -> AuditEnvelope | AuditEnvelopeV2:
    """Parse an envelope of either format by its declared ``schema``.

    Text input is parsed under the strict policy (duplicate keys, non-finite
    numbers, BOM and the like are refused). v1 envelopes keep their original
    lenient field handling and original canonical bytes; v2 envelopes are
    parsed strictly. Unknown schemas are refused.

    This is the lenient reader kept for compatibility. For an envelope that may end in an
    independently trusted acceptance, use :func:`parse_envelope_strict` (or
    :func:`regaudit_fhe.verify_trusted`, which does so for you).
    """
    if isinstance(data, str | bytes | bytearray):
        data = loads_strict(data)
    if not isinstance(data, Mapping):
        raise EnvelopeFormatError("BAD_TYPE", "envelope must be a JSON object")
    schema = data.get("schema")
    if schema == SCHEMA_V2:
        return AuditEnvelopeV2.from_dict(data)
    if schema == SCHEMA_V1:
        try:
            env = AuditEnvelope.from_dict(data)
            if _has_unread_members(data):
                # Kept readable for old reports. verify() says so, and refuses the object outside development.
                object.__setattr__(env, "_members_left_out", True)
            return env
        except (KeyError, TypeError, ValueError) as exc:
            raise EnvelopeFormatError("BAD_VALUE", f"malformed v1 envelope: {exc}") from exc
    if not isinstance(schema, str):  # not quoted: Python refuses to print a very long integer
        raise EnvelopeFormatError("BAD_SCHEMA", "envelope schema must be a string")
    raise EnvelopeFormatError("BAD_SCHEMA", f"unknown envelope schema {schema!r}")


# ---------------------------------------------------------------------------
# Strict parsing for any path that can end in TRUSTED
# ---------------------------------------------------------------------------

_V1_STRICT_REQUIRED = frozenset(
    {
        "schema",
        "schema_version",
        "algorithm_version",
        "primitive",
        "backend",
        "parameter_set",
        "parameter_set_hash",
        "regulations",
        "result",
        "input_commitments",
        "depth_budget",
        "issued_at",
        "issuer",
        "receipt",
    }
)
_V1_STRICT_OPTIONAL = frozenset({"timestamp", "dp"})
_V1_STRICT_STRINGS = (
    "schema_version",
    "algorithm_version",
    "primitive",
    "backend",
    "parameter_set_hash",
    "issued_at",
    "issuer",
)
_V1_RECEIPT_KEYS = frozenset(
    {"sha256", "signature_alg", "signature_b64", "key_id", "public_key_pem"}
)
_V1_TIMESTAMP_KEYS = frozenset({"issuer", "token_b64", "issued_at"})
_PLAIN_JSON_MAX_DEPTH = 64
# For a report given as Python objects. Well above the limit for text, so it only stops values no real report has.
_PLAIN_JSON_MAX_SIZE = 4 * MAX_INPUT_BYTES


def _assert_plain_json(value: Any, known: dict[int, tuple[int, int]] | None = None) -> None:
    """Refuse anything that is not exactly what ``json.loads`` of finite JSON produces, or that is too large as JSON.

    A Python list or dict can hold the same object in many places, so a few lines of code can make a value whose JSON
    text would be astronomically long. Each container is therefore walked once, and its size counts every time it is used.
    Pass the same ``known`` for several values of one report, so that what they share is walked once for all of them.
    """
    _measure_plain_json(value, 0, {} if known is None else known)


def _digits(value: int) -> int:
    """A lower bound on the decimal digits of ``value``, without converting it."""
    return max(value.bit_length() - 1, 0) * 3 // 10 + 1


def assert_object_size(env: Any) -> None:
    """Refuse a report object that holds anything but plain values, or whose fields are too large as JSON.

    Runs before anything copies or serialises the fields. Unlike :func:`_assert_plain_json` this does not judge depth, and
    it also takes what ``to_dict`` converts: a tuple, a numpy number or a numeric numpy array. Every other type is refused
    by name rather than measured, because each has its own way to be small in memory and huge when it is read.
    """
    try:
        _measure_size([getattr(env, f.name) for f in dataclass_fields(env)], {})
    except (
        AttributeError,
        RecursionError,
    ) as exc:  # a missing field, or a value that contains itself
        raise EnvelopeFormatError(
            "BAD_TYPE", f"not a readable report: {type(exc).__name__}"
        ) from exc


def _measure_size(value: Any, known: dict[int, int]) -> int:
    """A lower bound on the length of ``value`` as JSON text, walking each container once.

    ``known`` maps the ``id`` of a container to its size. The report keeps every container alive, so an ``id`` is not
    reused during the walk.
    """
    if isinstance(value, str | bytes):
        return len(value) + 2
    if value is None or isinstance(value, bool | np.bool_):
        return 4
    if isinstance(value, int):
        return _digits(value)
    if isinstance(value, float | np.floating):
        return 3  # at least "0.0"
    if isinstance(value, np.integer):
        return 1
    if type(value) is np.ndarray and value.dtype.kind in "biuf":
        return _measure_array(value.shape, {"b": 4, "f": 3}.get(value.dtype.kind, 1))
    items: Iterable[Any]
    if isinstance(value, dict):
        items = (part for pair in dict.items(value) for part in pair)
    elif isinstance(value, list | tuple):
        items = value
    else:
        raise EnvelopeFormatError(
            "BAD_TYPE", f"report contains a non-JSON value ({type(value).__name__})"
        )
    if id(value) in known:
        return known[id(value)]
    size = 1  # the brackets, less the separator that the last item does not have
    for item in items:
        size = _bounded(size + _measure_size(item, known) + 1)
    known[id(value)] = size
    return size


def _measure_array(shape: tuple[int, ...], item: int) -> int:
    """The same for a numeric array whose elements take at least ``item`` characters.

    ``tolist`` makes a list for every row of every dimension, also when all of them are empty.
    """
    if not shape:
        return item  # one number, not a list
    size, count = 0, 1
    for length in shape:
        size = _bounded(size + count)
        count *= length
    return _bounded(size + (item + 1) * count)


def _bounded(size: int) -> int:
    if size > _PLAIN_JSON_MAX_SIZE:
        raise EnvelopeFormatError("BAD_VALUE", "report is too large")
    return size


def _measure_plain_json(
    value: Any, depth: int, known: dict[int, tuple[int, int]]
) -> tuple[int, int]:
    """The height of ``value`` and a lower bound on its length as JSON text.

    ``known`` maps the ``id`` of each container already walked to its result. The caller's value keeps every container
    alive, so an ``id`` is not reused during the walk.
    """
    if depth > _PLAIN_JSON_MAX_DEPTH:
        raise EnvelopeFormatError("BAD_VALUE", "report is nested too deeply")
    kind = type(value)
    if kind is str:
        return 0, len(value) + 2
    if value is None or kind is bool:
        return 0, 1
    if kind is int:
        return 0, _digits(value)
    if kind is float:
        if math.isnan(value) or math.isinf(value):
            raise EnvelopeFormatError("BAD_VALUE", "report contains a non-finite number")
        return 0, 1
    if kind is not list and kind is not dict:
        raise EnvelopeFormatError("BAD_TYPE", f"report contains a non-JSON value ({kind.__name__})")
    if id(value) in known:
        height, size = known[id(value)]
        if depth + height > _PLAIN_JSON_MAX_DEPTH:
            raise EnvelopeFormatError("BAD_VALUE", "report is nested too deeply")
        return height, size
    height, size = 0, 1
    if kind is dict:
        for key in value:
            if type(key) is not str:
                raise EnvelopeFormatError("BAD_TYPE", "report contains a non-string object key")
            size += len(key) + 3
    for item in value.values() if kind is dict else value:
        item_height, item_size = _measure_plain_json(item, depth + 1, known)
        height = max(height, item_height + 1)
        size += item_size + 1
        if size > _PLAIN_JSON_MAX_SIZE:
            raise EnvelopeFormatError("BAD_VALUE", "report is too large")
    known[id(value)] = (height, size)
    return height, size


def _require_strict_v1_shape(data: Mapping[str, Any]) -> None:
    """A report.v1 may carry exactly the members its signature was computed over.

    ``AuditEnvelope.from_dict`` ignores unknown members, supplies defaults for missing
    ones and coerces containers, so several different JSON texts verify as one signed
    body. That is harmless for a reader that re-serialises the verified object, and
    misleading for one that reads the file after the verdict. Every genuine report.v1
    written by regaudit-fhe 0.0.2 to 0.1.0 has exactly this shape.
    """
    unknown = set(data) - _V1_STRICT_REQUIRED - _V1_STRICT_OPTIONAL
    missing = _V1_STRICT_REQUIRED - set(data)
    if unknown:
        raise EnvelopeFormatError(
            "UNKNOWN_FIELD", f"report.v1 has unknown member(s) {sorted(unknown)}"
        )
    if missing:
        raise EnvelopeFormatError("MISSING_FIELD", f"report.v1 lacks member(s) {sorted(missing)}")
    for name in _V1_STRICT_STRINGS:
        if not isinstance(data[name], str):
            raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    for name in ("parameter_set", "result", "depth_budget", "receipt"):
        if not isinstance(data[name], dict):
            raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an object")
    regs = data["regulations"]
    if not isinstance(regs, list) or not all(isinstance(r, str) for r in regs):
        raise EnvelopeFormatError("BAD_TYPE", "regulations must be a list of strings")
    commitments = data["input_commitments"]
    if not isinstance(commitments, list) or not all(isinstance(c, dict) for c in commitments):
        raise EnvelopeFormatError("BAD_TYPE", "input_commitments must be a list of objects")
    for name in _V1_STRICT_OPTIONAL:
        if name in data and not isinstance(data[name], dict):
            raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an object when present")
    if set(data["receipt"]) != _V1_RECEIPT_KEYS:
        raise EnvelopeFormatError(
            "UNKNOWN_FIELD", f"receipt must have exactly the members {sorted(_V1_RECEIPT_KEYS)}"
        )
    if "timestamp" in data and set(data["timestamp"]) != _V1_TIMESTAMP_KEYS:
        raise EnvelopeFormatError(
            "UNKNOWN_FIELD", f"timestamp must have exactly the members {sorted(_V1_TIMESTAMP_KEYS)}"
        )


def _has_unread_members(data: Mapping[str, Any]) -> bool:
    """Whether a v1 report has members that its signature does not cover and that nothing reads."""
    receipt, timestamp = data.get("receipt"), data.get("timestamp")
    return bool(
        set(data) - _V1_STRICT_REQUIRED - _V1_STRICT_OPTIONAL
        or (isinstance(receipt, Mapping) and set(receipt) - _V1_RECEIPT_KEYS)
        or (isinstance(timestamp, Mapping) and set(timestamp) - _V1_TIMESTAMP_KEYS)
    )


def _dump_exact(value: Any) -> str:
    return json.dumps(
        value, sort_keys=True, allow_nan=False, ensure_ascii=True, separators=(",", ":")
    )


def parse_envelope_strict(
    data: Mapping[str, Any] | str | bytes,
) -> AuditEnvelope | AuditEnvelopeV2:
    """Parse an envelope so that the object verified is exactly the JSON that was read.

    Use this for every path that can end in ``TRUSTED``. Compared with
    :func:`parse_envelope` it additionally refuses:

    * for ``report.v1``: unknown top-level members, missing members that the lenient
      parser would default, containers of the wrong type, ``null`` for optional members,
      and extra members in ``receipt`` / ``timestamp`` (neither is covered by the v1
      signature);
    * for both formats: any report whose JSON is not identical, after sorting keys, to
      the re-serialisation of the object parsed from it (so ``1`` versus ``1.0``,
      coerced lists, aliased values and defaults all fail), non-finite numbers and
      non-JSON Python values.

    Text input is additionally refused for duplicate keys, ``NaN``/``Infinity``, a BOM
    and trailing data (``loads_strict``). A mapping cannot reveal duplicate keys that
    were dropped before it reached us; pass the text for end-to-end strictness.
    """
    if isinstance(data, str | bytes | bytearray):
        data = loads_strict(data)
    if not isinstance(data, Mapping):
        raise EnvelopeFormatError("BAD_TYPE", "envelope must be a JSON object")
    _assert_plain_json(data)
    if data.get("schema") == SCHEMA_V1:
        _require_strict_v1_shape(data)
    env = parse_envelope(data)
    try:
        same = _dump_exact(data) == _dump_exact(env.to_dict())
    except (TypeError, ValueError, RecursionError) as exc:
        raise EnvelopeFormatError("BAD_VALUE", f"report is not plain finite JSON: {exc}") from exc
    if not same:
        raise EnvelopeFormatError(
            "BAD_VALUE", "report JSON differs from the object parsed from it (non-canonical form)"
        )
    return env
