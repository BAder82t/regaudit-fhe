"""``ai_run`` v2: an issuer's statement about one AI evaluation run, as an in-toto Statement in DSSE.

The format is specified in ``docs/predicates/ai-run/v2/README.md``. In short: an in-toto Statement v1 whose
``predicateType`` is :data:`PREDICATE_TYPE`, serialised to bytes, signed with pure Ed25519 over the DSSE PAE of
those bytes, and carried in a DSSE envelope with exactly one signature. The issuer and key identity are inside the
signed predicate; the DSSE ``keyid`` is an unsigned hint that the verifier does not use.

What it means and does not mean is the same as for ``ai_run`` v1 (:mod:`regaudit_fhe.ai_run`): the named issuer,
holding a key in your trust store, signed these statements. The verifier does not fetch the model or the data,
does not re-run anything and cannot tell whether a value is true. It is not certification, audit or regulatory
approval.

Verification goes through :func:`regaudit_fhe.verification.verify` like every other report, so the trust-store,
key-lifecycle, timestamp, audience, age and replay rules are the same. The verifier never trusts parsed fields
handed to it: it re-reads them from the signed payload bytes (:func:`statement_view`).

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import base64
import binascii
import copy
import hashlib
import json
import math
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from ._keys import load_ed25519_public_key
from ._time import parse_rfc3339
from .ai_run import CLAIM_KINDS, MAX_CLAIMS, MAX_INPUTS, MAX_SHORT, MAX_TEXT, PRIMITIVE, STATEMENT
from .canonical import (
    MAX_INPUT_BYTES,
    CanonicalError,
    canonical_bytes,
    decode_canonical_b64,
    loads_strict,
)
from .report_v2 import (
    EnvelopeFormatError,
    _assert_plain_json,
    _ident,
    _timestamp_str,
    _uuid,
    public_key_fingerprint,
)
from .reports import KeyProvider

__all__ = [
    "PAYLOAD_TYPE",
    "PREDICATE_TYPE",
    "STATEMENT_TYPE",
    "AiRunStatementV2",
    "AiRunV2View",
    "ai_run_statement_v2",
    "is_dsse_document",
    "pae",
    "parse_ai_run_v2",
    "statement_view",
    "validate_statement",
]

STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/BAder82t/regaudit-fhe/tree/master/docs/predicates/ai-run/v2"
PAYLOAD_TYPE = "application/vnd.in-toto+json"
SEAL_DOMAIN = b"regaudit-fhe/ai-run/v2/sealed\x00"
TIMESTAMPS_FIELD = "regauditTimestamps"

INPUT_ROLES = ("evaluation_dataset", "inference_input", "configuration", "code")
MAX_AUDIENCE = 64
MAX_PACKAGES = 64
MAX_PROPERTIES = 32
MAX_TIMESTAMPS = 8
MAX_SAFE_INT = 2**53 - 1
SIGNATURE_BYTES = 64

# Used only with fullmatch: a `$` anchor with match() would also accept a final newline.
_ISSUED_AT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z")
_GIT_COMMIT = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_STD_B64 = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_URL_B64 = re.compile(r"[A-Za-z0-9_-]*={0,2}")

_STATEMENT_KEYS = frozenset({"_type", "subject", "predicateType", "predicate"})
_PREDICATE_REQUIRED = frozenset(
    {
        "statement",
        "issuer",
        "keyId",
        "publicKeyFingerprint",
        "deploymentId",
        "auditRunId",
        "issuedAt",
        "trustPolicyVersion",
        "inputs",
        "claims",
    }
)
_PREDICATE_OPTIONAL = frozenset({"audience", "runtime"})
_CLAIM_REQUIRED = frozenset({"kind", "metric", "value", "unit", "method"})
_CLAIM_OPTIONAL = frozenset({"dataset", "sampleSize", "interval"})
_INTERVAL_KEYS = frozenset({"lower", "upper", "level", "method"})
_TIMESTAMP_KEYS = frozenset({"issuer", "tokenB64", "issuedAt"})


# ---------------------------------------------------------------------------
# DSSE
# ---------------------------------------------------------------------------


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding: the exact bytes that are signed."""
    kind = payload_type.encode("utf-8")
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _dsse_b64(value: Any, name: str) -> bytes:
    """Decode DSSE base64: standard or URL-safe alphabet, padded, and canonical within its alphabet.

    DSSE requires verifiers to accept both alphabets. Within one alphabet the text must be the canonical encoding of
    its bytes, so unused trailing bits cannot be varied.
    """
    if not isinstance(value, str) or not value:
        raise EnvelopeFormatError("BAD_VALUE", f"{name} must be a non-empty base64 string")
    try:
        if _STD_B64.fullmatch(value):
            raw = base64.b64decode(value, validate=True)
            if base64.b64encode(raw).decode("ascii") == value:
                return raw
        elif _URL_B64.fullmatch(value):
            raw = base64.urlsafe_b64decode(value)
            if base64.urlsafe_b64encode(raw).decode("ascii") == value:
                return raw
    except (binascii.Error, ValueError):
        pass  # refused below, with the same message as text that decodes but is not canonical
    raise EnvelopeFormatError("BAD_VALUE", f"{name} is not canonical standard or URL-safe base64")


# ---------------------------------------------------------------------------
# Statement validation (closed vocabulary)
# ---------------------------------------------------------------------------


def _bad(message: str) -> EnvelopeFormatError:
    return EnvelopeFormatError("BAD_VALUE", message)


def _closed(
    value: Any, name: str, required: frozenset[str], optional: frozenset[str] = frozenset()
) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an object")
    extra = set(value) - required - optional
    if extra:
        raise EnvelopeFormatError("UNKNOWN_FIELD", f"{name}: unknown field(s) {sorted(extra)}")
    missing = required - set(value)
    if missing:
        raise EnvelopeFormatError("MISSING_FIELD", f"{name}: missing field(s) {sorted(missing)}")
    return value


def _short(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    if not value or len(value) > MAX_SHORT:
        raise _bad(f"{name} must be 1..{MAX_SHORT} characters")
    return value


def _text(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    if not value or len(value) > MAX_TEXT:
        raise _bad(f"{name} must be 1..{MAX_TEXT} characters")
    return value


def _number(value: Any, name: str) -> int | float:
    if isinstance(value, bool) or not isinstance(value, int | float):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a number")
    if isinstance(value, int) and abs(value) > MAX_SAFE_INT:
        raise _bad(f"{name} must be within +/-(2^53 - 1)")
    if isinstance(value, float) and not math.isfinite(value):
        raise _bad(f"{name} must be finite")
    return value


def _count(value: Any, name: str, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be an integer")
    if not low <= value <= high:
        raise _bad(f"{name} must be {low}..{high}")
    return value


def _list(value: Any, name: str, low: int, high: int) -> list[Any]:
    if not isinstance(value, list):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a list")
    if not low <= len(value) <= high:
        raise _bad(f"{name} must have {low}..{high} entries")
    return value


def _hex64(value: Any, name: str) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", f"{name} must be a string")
    if not _HEX64.fullmatch(value):
        raise _bad(f"{name} must be 64 lowercase hex characters")
    return value


def _sha256_only(value: Any, name: str) -> dict[str, str]:
    digest = _closed(value, name, frozenset({"sha256"}))
    return {"sha256": _hex64(digest["sha256"], f"{name}.sha256")}


def _issued_at(value: Any) -> str:
    if not isinstance(value, str):
        raise EnvelopeFormatError("BAD_TYPE", "issuedAt must be a string")
    if not _ISSUED_AT.fullmatch(value):
        raise _bad("issuedAt must be RFC 3339 in UTC with 'Z' and at most 6 fractional digits")
    try:
        parse_rfc3339(value)
    except ValueError as exc:
        raise _bad(f"issuedAt: {exc}") from exc
    return value


def _inputs(value: Any) -> tuple[list[dict[str, Any]], dict[str, str]]:
    roles: dict[str, str] = {}
    out: list[dict[str, Any]] = []
    for item in _list(value, "inputs", 0, MAX_INPUTS):
        entry = _closed(
            item, "inputs entry", frozenset({"role", "resource"}), frozenset({"version"})
        )
        role = entry["role"]
        if not isinstance(role, str) or role not in INPUT_ROLES:
            raise _bad(f"inputs role must be one of {list(INPUT_ROLES)}")
        resource = _closed(
            entry["resource"], "inputs.resource", frozenset({"name", "digest"}), frozenset({"uri"})
        )
        name = _short(resource["name"], "inputs.resource.name")
        if name in roles:
            raise _bad(f"duplicate input name {name!r}")
        roles[name] = role
        if role == "code":
            digest = _closed(
                resource["digest"],
                "inputs.resource.digest",
                frozenset(),
                frozenset({"sha256", "gitCommit"}),
            )
            if not digest:
                raise _bad("a code input needs sha256, gitCommit or both")
            checked: dict[str, str] = {}
            if "sha256" in digest:
                checked["sha256"] = _hex64(digest["sha256"], "inputs.resource.digest.sha256")
            if "gitCommit" in digest:
                commit = digest["gitCommit"]
                if not isinstance(commit, str) or not _GIT_COMMIT.fullmatch(commit):
                    raise _bad("gitCommit must be 40 or 64 lowercase hex characters")
                checked["gitCommit"] = commit
        else:
            checked = _sha256_only(resource["digest"], "inputs.resource.digest")
        res: dict[str, Any] = {"name": name, "digest": checked}
        if "uri" in resource:
            res["uri"] = _text(resource["uri"], "inputs.resource.uri")
        normalised: dict[str, Any] = {"role": role, "resource": res}
        if "version" in entry:
            normalised["version"] = _short(entry["version"], "inputs.version")
        out.append(normalised)
    return out, roles


def _runtime(value: Any) -> dict[str, Any]:
    runtime = _closed(value, "runtime", frozenset(), frozenset({"packages", "properties"}))
    out: dict[str, Any] = {}
    if "packages" in runtime:
        names: set[str] = set()
        packages = []
        for item in _list(runtime["packages"], "runtime.packages", 1, MAX_PACKAGES):
            pkg = _closed(item, "runtime.packages entry", frozenset({"name", "version"}))
            name = _short(pkg["name"], "runtime.packages.name")
            if name in names:
                raise _bad(f"duplicate package {name!r}")
            names.add(name)
            packages.append(
                {"name": name, "version": _short(pkg["version"], "runtime.packages.version")}
            )
        out["packages"] = packages
    if "properties" in runtime:
        props = runtime["properties"]
        if not isinstance(props, dict):
            raise EnvelopeFormatError("BAD_TYPE", "runtime.properties must be an object")
        if not 1 <= len(props) <= MAX_PROPERTIES:
            raise _bad(f"runtime.properties must have 1..{MAX_PROPERTIES} entries")
        out["properties"] = {
            _short(k, "runtime.properties key"): _short(v, "runtime.properties value")
            for k, v in props.items()
        }
    return out


def _claims(value: Any, roles: Mapping[str, str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[tuple[str, str | None]] = set()
    for item in _list(value, "claims", 1, MAX_CLAIMS):
        claim = _closed(item, "claims entry", _CLAIM_REQUIRED, _CLAIM_OPTIONAL)
        kind = claim["kind"]
        if not isinstance(kind, str) or kind not in CLAIM_KINDS:
            raise _bad(f"claim kind must be one of {list(CLAIM_KINDS)}")
        metric = _short(claim["metric"], "claims.metric")
        dataset = _short(claim["dataset"], "claims.dataset") if "dataset" in claim else None
        if dataset is not None and roles.get(dataset) != "evaluation_dataset":
            raise _bad(f"claim dataset {dataset!r} is not an evaluation_dataset input")
        key = (metric, dataset)
        if key in seen:
            raise _bad(f"duplicate claim for metric {metric!r} and dataset {dataset!r}")
        seen.add(key)
        normalised: dict[str, Any] = {
            "kind": kind,
            "metric": metric,
            "value": _number(claim["value"], "claims.value"),
            "unit": _short(claim["unit"], "claims.unit"),
            "method": _text(claim["method"], "claims.method"),
        }
        if dataset is not None:
            normalised["dataset"] = dataset
        if "sampleSize" in claim:
            normalised["sampleSize"] = _count(
                claim["sampleSize"], "claims.sampleSize", 1, MAX_SAFE_INT
            )
        if "interval" in claim:
            interval = _closed(claim["interval"], "claims.interval", _INTERVAL_KEYS)
            lower = _number(interval["lower"], "claims.interval.lower")
            upper = _number(interval["upper"], "claims.interval.upper")
            level = _number(interval["level"], "claims.interval.level")
            if lower > upper:
                raise _bad("claims.interval.lower must not exceed upper")
            if not 0 < level < 1:
                raise _bad("claims.interval.level must be strictly between 0 and 1")
            normalised["interval"] = {
                "lower": lower,
                "upper": upper,
                "level": level,
                "method": _text(interval["method"], "claims.interval.method"),
            }
        out.append(normalised)
    return out


def validate_statement(statement: Any) -> dict[str, Any]:
    """Strictly validate an ``ai_run`` v2 in-toto Statement and return a normalised copy.

    The vocabulary is closed at every level: unknown fields, unknown roles, unknown claim kinds and unknown digest
    algorithms are refused. Raises :class:`~regaudit_fhe.report_v2.EnvelopeFormatError`.
    """
    obj = _closed(statement, "statement", _STATEMENT_KEYS)
    if obj["_type"] != STATEMENT_TYPE:
        raise _bad(f"_type must be {STATEMENT_TYPE!r}")
    if obj["predicateType"] != PREDICATE_TYPE:
        raise _bad(f"predicateType must be {PREDICATE_TYPE!r}")
    subjects = _list(obj["subject"], "subject", 1, 1)
    subject = _closed(subjects[0], "subject entry", frozenset({"name", "digest"}))
    pred = _closed(obj["predicate"], "predicate", _PREDICATE_REQUIRED, _PREDICATE_OPTIONAL)
    if pred["statement"] != STATEMENT:
        raise _bad("statement must be the fixed attribution notice")
    tpv = pred["trustPolicyVersion"]
    if isinstance(tpv, bool) or not isinstance(tpv, int) or not 0 <= tpv <= MAX_SAFE_INT:
        raise _bad("trustPolicyVersion must be an integer >= 0")
    inputs, roles = _inputs(pred["inputs"])
    predicate: dict[str, Any] = {
        "statement": STATEMENT,
        "issuer": _ident(pred["issuer"], "issuer"),
        "keyId": _ident(pred["keyId"], "keyId"),
        "publicKeyFingerprint": _hex64(pred["publicKeyFingerprint"], "publicKeyFingerprint"),
        "deploymentId": _ident(pred["deploymentId"], "deploymentId"),
        "auditRunId": _uuid(pred["auditRunId"], "auditRunId"),
        "issuedAt": _issued_at(pred["issuedAt"]),
        "trustPolicyVersion": tpv,
        "inputs": inputs,
        "claims": _claims(pred["claims"], roles),
    }
    if "audience" in pred:
        audience = [
            _ident(v, "audience entry")
            for v in _list(pred["audience"], "audience", 1, MAX_AUDIENCE)
        ]
        if len(set(audience)) != len(audience):
            raise _bad("audience entries must be unique")
        predicate["audience"] = audience
    if "runtime" in pred:
        predicate["runtime"] = _runtime(pred["runtime"])
    return {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": _short(subject["name"], "subject.name"),
                "digest": _sha256_only(subject["digest"], "subject.digest"),
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": predicate,
    }


def _statement_from_payload(payload: bytes) -> dict[str, Any]:
    return validate_statement(loads_strict(payload))


# ---------------------------------------------------------------------------
# The envelope object
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AiRunStatementV2:
    """A parsed ``ai_run`` v2 DSSE envelope: the raw signed bytes plus the unsigned parts.

    It holds bytes, not parsed fields, so nothing can sit between what was signed and what is read. Use
    :meth:`statement` to read the statement. The verifier does the same from the bytes.
    """

    payload: bytes
    signature: bytes
    keyid: str = ""
    payload_type: str = PAYLOAD_TYPE
    timestamps: tuple[dict[str, str], ...] = field(default_factory=tuple)

    def pae(self) -> bytes:
        """The exact bytes the signature covers."""
        return pae(self.payload_type, self.payload)

    def sealed_digest(self) -> bytes:
        """Digest a timestamp token must bind: the PAE bytes and the signature, domain separated."""
        return hashlib.sha256(SEAL_DOMAIN + self.pae() + self.signature).digest()

    def statement(self) -> dict[str, Any]:
        """Parse and validate the signed payload. Raises :class:`EnvelopeFormatError` or ``CanonicalError``."""
        return _statement_from_payload(self.payload)

    def to_dict(self) -> dict[str, Any]:
        signature: dict[str, str] = {"sig": base64.b64encode(self.signature).decode("ascii")}
        if self.keyid:
            signature["keyid"] = self.keyid
        out: dict[str, Any] = {
            "payloadType": self.payload_type,
            "payload": base64.b64encode(self.payload).decode("ascii"),
            "signatures": [signature],
        }
        if self.timestamps:
            out[TIMESTAMPS_FIELD] = [dict(t) for t in self.timestamps]
        return out

    def to_json(self, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent, sort_keys=True)

    def with_timestamp(self, *, issuer: str, token: bytes, issued_at: datetime) -> AiRunStatementV2:
        """Return a copy with a timestamp token attached (unsigned, outside the payload)."""
        if issued_at.tzinfo is None or issued_at.utcoffset() is None:
            raise ValueError("issued_at must be an aware datetime")
        if len(self.timestamps) >= MAX_TIMESTAMPS:
            raise ValueError(f"at most {MAX_TIMESTAMPS} timestamps")
        entry = {
            "issuer": _ident(issuer, "timestamp issuer"),
            "tokenB64": base64.b64encode(token).decode("ascii"),
            "issuedAt": issued_at.isoformat(),
        }
        return AiRunStatementV2(
            payload=self.payload,
            signature=self.signature,
            keyid=self.keyid,
            payload_type=self.payload_type,
            timestamps=(*self.timestamps, entry),
        )


def is_dsse_document(data: Any) -> bool:
    """Whether a parsed JSON value looks like a DSSE envelope (has ``payloadType``) rather than a report."""
    return isinstance(data, dict) and "payloadType" in data


def parse_ai_run_v2(data: str | bytes | Mapping[str, Any]) -> AiRunStatementV2:
    """Strictly parse an ``ai_run`` v2 DSSE envelope, including the statement inside it.

    Text and bytes get duplicate-key detection and the 4 MiB size bound. Unknown envelope fields are ignored, as
    DSSE requires; the statement's vocabulary is closed. The signature is not checked here: that needs a trust
    store, see :func:`regaudit_fhe.verification.verify`. Raises :class:`EnvelopeFormatError` or
    :class:`~regaudit_fhe.canonical.CanonicalError`.
    """
    if isinstance(data, str | bytes):
        obj = loads_strict(data)
    else:
        # Check before copying: this refuses anything but exact JSON types (so a mapping that is not a dict, or
        # one that reads differently each time) and bounds the nesting depth, which deepcopy would not survive.
        _assert_plain_json(data)
        obj = copy.deepcopy(dict(data))
    if not isinstance(obj, dict):
        raise EnvelopeFormatError("BAD_TYPE", "a DSSE envelope must be a JSON object")
    for name in ("payloadType", "payload", "signatures"):
        if name not in obj:
            raise EnvelopeFormatError("MISSING_FIELD", f"envelope: missing field {name!r}")
    if obj["payloadType"] != PAYLOAD_TYPE:
        raise _bad(f"payloadType must be {PAYLOAD_TYPE!r}")
    signatures = obj["signatures"]
    if not isinstance(signatures, list):
        raise EnvelopeFormatError("BAD_TYPE", "signatures must be a list")
    if len(signatures) != 1:
        raise _bad("exactly one signature is required")
    entry = signatures[0]
    if not isinstance(entry, dict):
        raise EnvelopeFormatError("BAD_TYPE", "signatures entry must be an object")
    if "sig" not in entry:
        raise EnvelopeFormatError("MISSING_FIELD", "signatures entry: missing field 'sig'")
    signature = _dsse_b64(entry["sig"], "sig")
    if len(signature) != SIGNATURE_BYTES:
        raise _bad(f"sig must decode to {SIGNATURE_BYTES} bytes")
    keyid = entry.get("keyid", "")
    if not isinstance(keyid, str):
        raise EnvelopeFormatError("BAD_TYPE", "keyid must be a string")
    payload = _dsse_b64(obj["payload"], "payload")
    if len(payload) > MAX_INPUT_BYTES:
        raise _bad(f"payload exceeds {MAX_INPUT_BYTES} bytes")
    _statement_from_payload(payload)

    timestamps: list[dict[str, str]] = []
    if TIMESTAMPS_FIELD in obj:
        for item in _list(obj[TIMESTAMPS_FIELD], TIMESTAMPS_FIELD, 0, MAX_TIMESTAMPS):
            ts = _closed(item, f"{TIMESTAMPS_FIELD} entry", _TIMESTAMP_KEYS)
            token = ts["tokenB64"]
            if not isinstance(token, str):
                raise EnvelopeFormatError("BAD_TYPE", "tokenB64 must be a string")
            try:
                decode_canonical_b64(token)
            except ValueError as exc:
                raise _bad(f"tokenB64: {exc}") from exc
            timestamps.append(
                {
                    "issuer": _ident(ts["issuer"], "timestamp issuer"),
                    "tokenB64": token,
                    "issuedAt": _timestamp_str(ts["issuedAt"], "timestamp issuedAt"),
                }
            )
    return AiRunStatementV2(
        payload=payload,
        signature=signature,
        keyid=keyid,
        payload_type=PAYLOAD_TYPE,
        timestamps=tuple(timestamps),
    )


# ---------------------------------------------------------------------------
# What the verifier reads
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class AiRunV2View:
    """The fields the verifier reads, taken from the signed payload of one :class:`AiRunStatementV2`.

    Attribute names match :class:`~regaudit_fhe.report_v2.AuditEnvelopeV2` so the shared verification steps read
    either. ``timestamps`` uses that class's entry keys (``issuer``, ``token_b64``, ``issued_at``).
    """

    statement: dict[str, Any]
    issuer: str
    key_id: str
    public_key_fingerprint: str
    deployment_id: str
    audit_run_id: str
    issued_at: str
    audience: list[str] | None
    timestamps: list[dict[str, str]]
    signing_input: bytes
    signature: bytes
    sealed: bytes
    primitive: str = PRIMITIVE
    regulations: tuple[str, ...] = ()
    parameter_set_hash: str = ""

    def sealed_digest(self) -> bytes:
        return self.sealed


def statement_view(env: AiRunStatementV2) -> AiRunV2View:
    """Re-read everything the verifier needs from ``env``'s signed bytes.

    Raises :class:`EnvelopeFormatError`, ``CanonicalError`` or ``ValueError`` if anything is malformed.
    """
    if env.payload_type != PAYLOAD_TYPE:
        raise _bad(f"payloadType must be {PAYLOAD_TYPE!r}")
    if len(env.signature) != SIGNATURE_BYTES:
        raise _bad(f"sig must be {SIGNATURE_BYTES} bytes")
    if len(env.payload) > MAX_INPUT_BYTES:
        raise _bad(f"payload exceeds {MAX_INPUT_BYTES} bytes")
    if len(env.timestamps) > MAX_TIMESTAMPS:
        raise _bad(f"at most {MAX_TIMESTAMPS} timestamps")
    statement = _statement_from_payload(env.payload)
    predicate = statement["predicate"]
    timestamps = []
    for ts in env.timestamps:
        _closed(ts, f"{TIMESTAMPS_FIELD} entry", _TIMESTAMP_KEYS)
        decode_canonical_b64(ts["tokenB64"])
        timestamps.append(
            {
                "issuer": _ident(ts["issuer"], "timestamp issuer"),
                "token_b64": ts["tokenB64"],
                "issued_at": _timestamp_str(ts["issuedAt"], "timestamp issuedAt"),
            }
        )
    signing_input = env.pae()
    return AiRunV2View(
        statement=statement,
        issuer=predicate["issuer"],
        key_id=predicate["keyId"],
        public_key_fingerprint=predicate["publicKeyFingerprint"],
        deployment_id=predicate["deploymentId"],
        audit_run_id=predicate["auditRunId"],
        issued_at=predicate["issuedAt"],
        audience=list(predicate["audience"]) if "audience" in predicate else None,
        timestamps=timestamps,
        signing_input=signing_input,
        signature=env.signature,
        sealed=hashlib.sha256(SEAL_DOMAIN + signing_input + env.signature).digest(),
    )


def verify_statement_signature(public_key_pem: str, view: AiRunV2View) -> bool:
    """Pure Ed25519 (RFC 8032) over the PAE bytes. Never raises."""
    try:
        load_ed25519_public_key(public_key_pem).verify(view.signature, view.signing_input)
    except Exception:
        return False
    return True


# ---------------------------------------------------------------------------
# Producing
# ---------------------------------------------------------------------------


def _utc_z(when: datetime) -> str:
    if when.tzinfo is None or when.utcoffset() is None:
        raise ValueError("issued_at must be an aware datetime")
    return when.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def ai_run_statement_v2(
    *,
    signer: KeyProvider,
    deployment_id: str,
    subject: Mapping[str, Any],
    inputs: Sequence[Mapping[str, Any]],
    claims: Sequence[Mapping[str, Any]],
    runtime: Mapping[str, Any] | None = None,
    audit_run_id: str | None = None,
    audience: Sequence[str] | None = None,
    issued_at: datetime | None = None,
    trust_policy_version: int = 1,
) -> AiRunStatementV2:
    """Build and sign an ``ai_run`` v2 statement.

    ``subject`` is ``{"name": ..., "digest": {"sha256": ...}}`` for the model. ``inputs`` entries are
    ``{"role", "resource": {"name", "digest", "uri"?}, "version"?}``. The result is parsed back strictly before it
    is returned, so this cannot emit a statement the verifier would refuse to read. Raises
    :class:`EnvelopeFormatError` if the statement does not satisfy the closed vocabulary.
    """
    predicate: dict[str, Any] = {
        "statement": STATEMENT,
        "issuer": signer.issuer,
        "keyId": signer.key_id,
        "publicKeyFingerprint": public_key_fingerprint(signer.public_key_pem()),
        "deploymentId": deployment_id,
        "auditRunId": audit_run_id if audit_run_id is not None else str(uuid.uuid4()),
        "issuedAt": _utc_z(issued_at or datetime.now(timezone.utc)),
        "trustPolicyVersion": trust_policy_version,
        "inputs": copy.deepcopy([dict(i) for i in inputs]),
        "claims": copy.deepcopy([dict(c) for c in claims]),
    }
    if audience is not None:
        predicate["audience"] = list(audience)
    if runtime is not None:
        predicate["runtime"] = copy.deepcopy(dict(runtime))
    statement = validate_statement(
        {
            "_type": STATEMENT_TYPE,
            "subject": [copy.deepcopy(dict(subject))],
            "predicateType": PREDICATE_TYPE,
            "predicate": predicate,
        }
    )
    try:
        payload = canonical_bytes(statement)
    except CanonicalError as exc:
        raise _bad(str(exc)) from exc
    signature = signer.sign(pae(PAYLOAD_TYPE, payload))
    built = AiRunStatementV2(payload=payload, signature=signature, keyid=signer.key_id)
    return parse_ai_run_v2(built.to_dict())
