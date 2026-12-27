"""``ai_run`` v2: an in-toto Statement v1 in a DSSE envelope, through the parser and the shared verifier.

Covers the format rules of docs/predicates/ai-run/v2/README.md, the committed vectors (frozen bytes, golden
constants duplicated here on purpose, an independent PAE and signature check), and every verification step the
statement goes through: trust store, identity binding, key lifecycle, timestamps, audience, age and replay, plus
``verify_trusted``, the buyer's ``evaluate_evidence`` and the command line. Synthetic keys and values only.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib
import importlib.util
import json
import uuid
from collections.abc import Iterator, Mapping
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, load_pem_public_key

import regaudit_fhe as rf
import regaudit_fhe._revocation_gate as gate
from regaudit_fhe._keys import spki_fingerprint
from regaudit_fhe._revocation_state import FileStateStore
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.ai_run_v2 import (
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    AiRunStatementV2,
    ai_run_statement_v2,
    parse_ai_run_v2,
    validate_statement,
)
from regaudit_fhe.canonical import CanonicalError, canonical_bytes
from regaudit_fhe.cli import main
from regaudit_fhe.evidence_policy import evaluate_evidence, parse_policy
from regaudit_fhe.replay import SqliteReplayCache
from regaudit_fhe.report_v2 import EnvelopeFormatError
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.trusted import TrustVerdict, verify_trusted
from regaudit_fhe.verification import (
    PolicyError,
    TimestampEvidence,
    VerificationPolicy,
    VerificationUnavailable,
    verify,
)

VECTORS = Path(__file__).parent / "vectors" / "ai_run_v2"
VEC = json.loads((VECTORS / "vectors.json").read_text(encoding="utf-8"))
UTC = timezone.utc
ISSUED = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)

# --- golden known answers (duplicated on purpose) ----------------------------
RFC8032_TEST1_PUBLIC = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
GOLDEN = {
    "pae_sha256": "1e930dbacf148054d1c7f0972e3df0c43de6d27c0c7969955ee0a47ec60bd754",
    "payload_sha256": "f2dca273b4af8d5f30753ae8a73468c35002a6625231d50122d9922ad11ad0ee",
    "sealed_digest_hex": "acb345055132f044d0482016bb75e33541edfb04c4577791edff039fae5e99fb",
    "signature_b64": (
        "GKn4c7QM40dUP2LvQanrCwX071scoRSzG/2OkdEhA2s3BpP565dpkQo9ESQMbPpc5+TiZReXJgIiledurKIyAA=="
    ),
}
PREDICATE_TYPE_FROZEN = (
    "https://github.com/BAder82t/regaudit-fhe/tree/master/docs/predicates/ai-run/v2"
)


def _generator():
    spec = importlib.util.spec_from_file_location(
        "ai_run_v2_vector_generator", VECTORS / "generate.py"
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GEN = _generator()


def _case(name: str) -> dict[str, Any]:
    return next(c for c in VEC["cases"] if c["name"] == name)


# --- helpers ------------------------------------------------------------------


def _signer(issuer: str = "eval-lab", key_id: str = "lab-1") -> rf.Signer:
    return rf.Signer.generate(issuer=issuer, key_id=key_id)


def _store(signer: rf.Signer, **over: Any) -> TrustStore:
    entry: dict[str, Any] = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["ai_run"],
    }
    entry.update(over)
    return TrustStore.from_dict(
        {"entries": {signer.key_id: {k: v for k, v in entry.items() if v is not None}}}
    )


def _stmt(signer: rf.Signer, *, value: float = 0.93, **kw: Any) -> AiRunStatementV2:
    kw.setdefault("issued_at", ISSUED)
    return ai_run_statement_v2(
        signer=signer,
        deployment_id="lab-prod",
        subject={"name": "model-x", "digest": {"sha256": "a" * 64}},
        inputs=[
            {
                "role": "evaluation_dataset",
                "resource": {"name": "holdout", "digest": {"sha256": "b" * 64}},
            }
        ],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": value,
                "unit": "fraction",
                "method": "top-1 on the holdout set, one run",
                "dataset": "holdout",
            }
        ],
        **kw,
    )


def _vp(**kw: Any) -> VerificationPolicy:
    return VerificationPolicy(now=lambda: NOW, **kw)


def _blocking(env: Any, policy: VerificationPolicy) -> tuple[str, ...]:
    return verify(env, policy).blocking_reasons


def _resign(env: AiRunStatementV2, signer: rf.Signer, change) -> dict[str, Any]:
    """Change the statement, then sign the new bytes properly (bypassing the producer's validation)."""
    statement = json.loads(env.payload)
    change(statement)
    payload = canonical_bytes(statement)
    sig = signer.sign(_hand_pae(PAYLOAD_TYPE, payload))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": base64.b64encode(payload).decode(),
        "signatures": [{"keyid": signer.key_id, "sig": base64.b64encode(sig).decode()}],
    }


def _hand_pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1.0.2 PAE written out from the spec, independently of the library."""
    kind = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(kind)).encode("ascii")
        + b" "
        + kind
        + b" "
        + str(len(payload)).encode("ascii")
        + b" "
        + payload
    )


# --- vectors ------------------------------------------------------------------


def test_committed_vectors_are_exactly_what_the_generator_produces():
    assert (VECTORS / "vectors.json").read_text(encoding="utf-8") == GEN.render()


def test_the_vector_key_is_rfc8032_test_1():
    pem = VEC["key"]["public_key_pem"]
    raw = load_pem_public_key(pem.encode()).public_bytes(Encoding.Raw, PublicFormat.Raw)
    assert raw.hex() == RFC8032_TEST1_PUBLIC


def test_golden_constants_are_frozen():
    assert VEC["golden"] == GOLDEN
    assert VEC["predicate_type"] == PREDICATE_TYPE == PREDICATE_TYPE_FROZEN
    assert VEC["payload_type"] == PAYLOAD_TYPE == "application/vnd.in-toto+json"


def test_the_signature_is_pure_ed25519_over_the_hand_written_pae():
    full = _case("valid_full")["envelope"]
    payload = base64.b64decode(full["payload"])
    signing_input = _hand_pae(full["payloadType"], payload)
    assert hashlib.sha256(signing_input).hexdigest() == GOLDEN["pae_sha256"]
    assert hashlib.sha256(payload).hexdigest() == GOLDEN["payload_sha256"]
    key = load_pem_public_key(VEC["key"]["public_key_pem"].encode())
    key.verify(base64.b64decode(full["signatures"][0]["sig"]), signing_input)  # raises if wrong
    assert full["signatures"][0]["sig"] == GOLDEN["signature_b64"]


def test_the_sealed_digest_covers_the_pae_and_the_signature():
    env = parse_ai_run_v2(_case("valid_full")["envelope"])
    expected = hashlib.sha256(
        b"regaudit-fhe/ai-run/v2/sealed\x00" + _hand_pae(PAYLOAD_TYPE, env.payload) + env.signature
    ).hexdigest()
    assert env.sealed_digest().hex() == expected == GOLDEN["sealed_digest_hex"]


@pytest.mark.parametrize("name", [c["name"] for c in VEC["cases"]])
def test_every_vector_gives_its_expected_outcome(name):
    case = _case(name)
    assert GEN.outcome(case["envelope"]) == case["expect"]


def test_the_vectors_cover_acceptance_verification_refusals_and_parse_refusals():
    kinds = {
        "TRUSTED"
        if c["expect"].get("trust_status") == "TRUSTED"
        else c["expect"].get("trust_status", "PARSE")
        for c in VEC["cases"]
    }
    assert kinds == {"TRUSTED", "INVALID", "PARSE"}


# --- producing ------------------------------------------------------------------


def test_the_producer_round_trips_through_text_and_is_deterministic():
    signer = _signer()
    a = _stmt(signer, audit_run_id=str(uuid.UUID(int=1)))
    b = _stmt(signer, audit_run_id=str(uuid.UUID(int=1)))
    assert a.payload == b.payload and a.signature == b.signature
    again = parse_ai_run_v2(a.to_json())
    assert again == a
    assert again.statement()["predicate"]["keyId"] == "lab-1"
    assert again.keyid == "lab-1"


def test_the_producer_writes_utc_with_z_and_a_fresh_run_id():
    signer = _signer()
    a = _stmt(signer, issued_at=datetime(2026, 12, 1, 14, 0, tzinfo=timezone(timedelta(hours=2))))
    b = _stmt(signer)
    pa, pb = a.statement()["predicate"], b.statement()["predicate"]
    assert pa["issuedAt"] == "2026-12-01T12:00:00Z"
    assert pa["auditRunId"] != pb["auditRunId"]


def test_the_producer_refuses_what_the_parser_would_refuse():
    with pytest.raises(EnvelopeFormatError):
        _stmt(_signer(), value=True)  # a bool is not a number here
    with pytest.raises(ValueError):
        _stmt(_signer(), issued_at=datetime(2026, 12, 1, 12, 0))  # naive time


def test_the_payload_has_no_fhe_fields():
    predicate = _stmt(_signer()).statement()["predicate"]
    for name in (
        "backend",
        "parameter_set",
        "parameter_set_hash",
        "depth_budget",
        "regulations",
        "dp",
    ):
        assert name not in predicate


# --- parsing --------------------------------------------------------------------


def _mutate_statement(change) -> dict[str, Any]:
    signer = _signer()
    return _resign(_stmt(signer), signer, change)


def _pred(**fields):
    def change(statement):
        statement["predicate"].update(fields)

    return change


def _claim(**fields):
    def change(statement):
        statement["predicate"]["claims"][0].update(fields)

    return change


def _delete(*path):
    def change(statement):
        node = statement
        for key in path[:-1]:
            node = node[key]
        del node[path[-1]]

    return change


REFUSED_STATEMENTS = {
    "statement notice changed": _pred(statement="signed claim"),
    "uppercase uuid": _pred(auditRunId=str(uuid.UUID(int=0xABCDEF)).upper()),
    "negative trust policy version": _pred(trustPolicyVersion=-1),
    "bool trust policy version": _pred(trustPolicyVersion=True),
    "empty audience": _pred(audience=[]),
    "duplicate audience": _pred(audience=["a", "a"]),
    "65 audience entries": _pred(audience=[f"v{i}" for i in range(65)]),
    "issuedAt lowercase z": _pred(issuedAt="2026-12-01T12:00:00z"),
    "issuedAt 7 fraction digits": _pred(issuedAt="2026-12-01T12:00:00.1234567Z"),
    "no claims": _pred(claims=[]),
    "65 inputs": _pred(
        inputs=[
            {"role": "configuration", "resource": {"name": f"c{i}", "digest": {"sha256": "c" * 64}}}
            for i in range(65)
        ]
    ),
    "duplicate input names": _pred(
        inputs=[
            {
                "role": "evaluation_dataset",
                "resource": {"name": "holdout", "digest": {"sha256": "b" * 64}},
            },
            {
                "role": "configuration",
                "resource": {"name": "holdout", "digest": {"sha256": "c" * 64}},
            },
        ]
    ),
    "unknown input role": _pred(
        inputs=[
            {"role": "training_dataset", "resource": {"name": "t", "digest": {"sha256": "b" * 64}}}
        ]
    ),
    "code input with an empty digest": _pred(
        inputs=[{"role": "code", "resource": {"name": "e.py", "digest": {}}}]
    ),
    "git commit of 39 characters": _pred(
        inputs=[{"role": "code", "resource": {"name": "e.py", "digest": {"gitCommit": "a" * 39}}}]
    ),
    "dataset digest with sha512 as well": _pred(
        inputs=[
            {
                "role": "evaluation_dataset",
                "resource": {
                    "name": "holdout",
                    "digest": {"sha256": "b" * 64, "sha512": "b" * 128},
                },
            }
        ]
    ),
    "claim dataset is a configuration input": _pred(
        inputs=[
            {
                "role": "configuration",
                "resource": {"name": "holdout", "digest": {"sha256": "b" * 64}},
            }
        ]
    ),
    "duplicate claim": lambda s: s["predicate"]["claims"].append(
        copy.deepcopy(s["predicate"]["claims"][0])
    ),
    "bool value": _claim(value=True),
    "integer value beyond 2^53": _claim(value=2**53),
    "sample size 0": _claim(sampleSize=0),
    "interval lower above upper": _claim(
        interval={"lower": 0.9, "upper": 0.8, "level": 0.95, "method": "m"}
    ),
    "interval level 1": _claim(interval={"lower": 0.8, "upper": 0.9, "level": 1, "method": "m"}),
    "interval level 0": _claim(interval={"lower": 0.8, "upper": 0.9, "level": 0, "method": "m"}),
    "interval unknown field": _claim(
        interval={"lower": 0.8, "upper": 0.9, "level": 0.95, "method": "m", "seed": 1}
    ),
    "unknown claim kind": _claim(kind="benchmark_score"),
    "empty runtime packages": _pred(runtime={"packages": []}),
    "33 runtime properties": _pred(runtime={"properties": {f"k{i}": "v" for i in range(33)}}),
    "unknown runtime field": _pred(runtime={"gpu": "x"}),
    "two subjects": lambda s: s["subject"].append(copy.deepcopy(s["subject"][0])),
    "subject without a name": _delete("subject", 0, "name"),
    "unknown statement field": lambda s: s.update(extra=1),
    "missing keyId": _delete("predicate", "keyId"),
    # A regex anchored with `$` also matches before a final newline; every hex and time field must refuse one.
    "subject sha256 with a trailing newline": lambda s: s["subject"][0]["digest"].update(
        sha256="a" * 64 + "\n"
    ),
    "input sha256 with a trailing newline": lambda s: s["predicate"]["inputs"][0]["resource"][
        "digest"
    ].update(sha256="b" * 64 + "\n"),
    "fingerprint with a trailing newline": lambda s: s["predicate"].update(
        publicKeyFingerprint=s["predicate"]["publicKeyFingerprint"] + "\n"
    ),
    "issuedAt with a trailing newline": _pred(issuedAt="2026-12-01T12:00:00Z\n"),
    "code sha256 with a trailing newline": lambda s: s["predicate"]["inputs"].append(
        {"role": "code", "resource": {"name": "e.py", "digest": {"sha256": "c" * 64 + "\n"}}}
    ),
    "git commit with a trailing newline": lambda s: s["predicate"]["inputs"].append(
        {"role": "code", "resource": {"name": "e.py", "digest": {"gitCommit": "a" * 40 + "\n"}}}
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED_STATEMENTS))
def test_a_statement_outside_the_closed_vocabulary_is_refused(name):
    document = _mutate_statement(REFUSED_STATEMENTS[name])
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)


def test_a_code_input_may_be_identified_by_git_commit_sha256_or_both():
    for digest in (
        {"gitCommit": "a" * 40},
        {"gitCommit": "a" * 64},
        {"sha256": "c" * 64, "gitCommit": "a" * 40},
    ):
        document = _mutate_statement(
            _pred(
                inputs=[
                    {
                        "role": "evaluation_dataset",
                        "resource": {"name": "holdout", "digest": {"sha256": "b" * 64}},
                    },
                    {"role": "code", "resource": {"name": "e.py", "digest": digest}},
                ]
            )
        )
        parse_ai_run_v2(document)


def _envelope_variant(change) -> dict[str, Any]:
    document = _stmt(_signer()).to_dict()
    change(document)
    return document


REFUSED_ENVELOPES = {
    "missing payload": lambda d: d.pop("payload"),
    "signatures not a list": lambda d: d.update(signatures={"sig": "x"}),
    "no signatures": lambda d: d.update(signatures=[]),
    "empty sig": lambda d: d["signatures"][0].update(sig=""),
    "keyid not a string": lambda d: d["signatures"][0].update(keyid=1),
    "non-canonical base64 trailing bits": lambda d: d["signatures"][0].update(
        sig=d["signatures"][0]["sig"][:-3] + "B=="
    ),
    "payload not base64": lambda d: d.update(payload="not base64!"),
    "payload not json": lambda d: d.update(payload=base64.b64encode(b"\xff\xfe").decode()),
    "sig with a trailing newline": lambda d: d["signatures"][0].update(
        sig=d["signatures"][0]["sig"] + "\n"
    ),
    "payload with a trailing newline": lambda d: d.update(payload=d["payload"] + "\n"),
    "nine timestamps": lambda d: d.update(
        regauditTimestamps=[{"issuer": "t", "tokenB64": "AAAA", "issuedAt": "2026-12-01T12:00:00Z"}]
        * 9
    ),
    "url-safe timestamp token": lambda d: d.update(
        regauditTimestamps=[{"issuer": "t", "tokenB64": "-_-_", "issuedAt": "2026-12-01T12:00:00Z"}]
    ),
    "unknown timestamp field": lambda d: d.update(
        regauditTimestamps=[
            {"issuer": "t", "tokenB64": "AAAA", "issuedAt": "2026-12-01T12:00:00Z", "x": 1}
        ]
    ),
}


@pytest.mark.parametrize("name", sorted(REFUSED_ENVELOPES))
def test_a_malformed_envelope_is_refused(name):
    document = _envelope_variant(REFUSED_ENVELOPES[name])
    with pytest.raises((EnvelopeFormatError, CanonicalError)):
        parse_ai_run_v2(document)


def test_text_input_refuses_duplicate_envelope_keys():
    text = _stmt(_signer()).to_json(indent=None)
    doubled = text.replace('"payloadType":', '"payloadType": "x", "payloadType":', 1)
    with pytest.raises(CanonicalError):
        parse_ai_run_v2(doubled)


def test_a_mapping_with_non_json_values_is_refused():
    document = _stmt(_signer()).to_dict()

    class Sneaky(str):
        pass

    document["payloadType"] = Sneaky(PAYLOAD_TYPE)
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)


class _MappingView(Mapping[str, Any]):
    """A read-only mapping that is not a dict."""

    def __init__(self, data: dict[str, Any]) -> None:
        self._data = data

    def __getitem__(self, key: str) -> Any:
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)


def test_a_mapping_that_is_not_a_dict_is_refused():
    signer = _signer()
    view = _MappingView(_stmt(signer).to_dict())
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(view)
    verdict = verify_trusted(view, _store(signer), policy=_vp())
    assert verdict.verdict is TrustVerdict.INVALID and verdict.reasons == ("MALFORMED_REPORT",)


def test_deep_nesting_in_an_ignored_envelope_field_is_refused_without_raising():
    signer = _signer()
    document = _stmt(signer).to_dict()
    nested: Any = []
    for _ in range(5000):
        nested = [nested]
    document["x-ignored"] = nested
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)
    verdict = verify_trusted(document, _store(signer), policy=_vp())
    assert verdict.verdict is TrustVerdict.INVALID and verdict.reasons == ("MALFORMED_REPORT",)


def test_validate_statement_returns_the_normalised_statement():
    statement = _stmt(_signer()).statement()
    assert validate_statement(copy.deepcopy(statement)) == statement


# --- the verifier ------------------------------------------------------------------


def test_a_statement_from_a_key_in_the_store_is_trusted():
    signer = _signer()
    result = verify(_stmt(signer), _vp(trust_store=_store(signer)))
    assert result.trust_status == "TRUSTED" and result.accepted
    assert result.format == "ai-run.v2"
    assert result.primitive == "ai_run" and result.key_id == "lab-1" and result.issuer == "eval-lab"
    assert result.deployment_id == "lab-prod"


def test_without_a_trust_store_there_is_nothing_to_verify_against_even_in_development():
    env = _stmt(_signer())
    with pytest.raises(VerificationUnavailable):
        verify(env, _vp())
    with pytest.raises(VerificationUnavailable):
        verify(env, _vp(allow_self_signed=True))


def test_the_key_comes_from_the_store_never_from_the_envelope():
    signer, impostor = _signer(), _signer()  # same issuer and key id, different key
    result = verify(_stmt(impostor), _vp(trust_store=_store(signer)))
    assert set(result.blocking_reasons) == {"SIGNATURE_INVALID", "FINGERPRINT_MISMATCH"}
    assert not result.accepted and not result.integrity_valid


def test_an_entry_that_does_not_name_ai_run_is_refused():
    signer = _signer()
    assert _blocking(_stmt(signer), _vp(trust_store=_store(signer, primitives=None))) == (
        "PRIMITIVE_NOT_ALLOWED",
    )
    assert _blocking(_stmt(signer), _vp(trust_store=_store(signer, primitives=["fairness"]))) == (
        "PRIMITIVE_NOT_ALLOWED",
    )


def test_a_parameter_set_pin_cannot_be_met_by_a_statement():
    signer = _signer()
    assert "PIN_MISMATCH" in _blocking(
        _stmt(signer), _vp(trust_store=_store(signer, parameter_set_pin="d" * 64))
    )


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"status": "retired", "retired_at": "2026-11-30T00:00:00Z"}, "KEY_RETIRED_NO_CHRONOLOGY"),
        ({"status": "compromised"}, "KEY_COMPROMISED_NO_CHRONOLOGY"),
        ({"not_before": "2026-12-01T13:00:00Z"}, "KEY_NOT_YET_VALID"),
    ],
)
def test_key_lifecycle_applies(over, code):
    signer = _signer()
    assert code in _blocking(_stmt(signer), _vp(trust_store=_store(signer, **over)))


def _tsa(gen_time: datetime):
    def verifier(digest: bytes, token: bytes):
        return TimestampEvidence(gen_time, timedelta(0)) if token == b"ok:" + digest else None

    return verifier


def test_a_timestamp_over_the_sealed_digest_gives_authenticated_chronology():
    signer = _signer()
    env = _stmt(signer)
    gen = ISSUED + timedelta(minutes=5)
    stamped = env.with_timestamp(issuer="tsa", token=b"ok:" + env.sealed_digest(), issued_at=gen)
    assert (
        stamped.sealed_digest() == env.sealed_digest()
    )  # attaching a token changes nothing signed
    result = verify(stamped, _vp(trust_store=_store(signer), timestamp_verifier=_tsa(gen)))
    assert result.accepted and result.timestamp_status == "VERIFIED"
    assert result.chronology == "AUTHENTICATED" and result.signed_not_after == gen.isoformat()
    again = parse_ai_run_v2(stamped.to_json())
    assert verify(again, _vp(trust_store=_store(signer), timestamp_verifier=_tsa(gen))).accepted


def test_a_timestamp_over_anything_else_fails():
    signer = _signer()
    env = _stmt(signer)
    stamped = env.with_timestamp(issuer="tsa", token=b"ok:" + bytes(32), issued_at=ISSUED)
    result = verify(stamped, _vp(trust_store=_store(signer), timestamp_verifier=_tsa(ISSUED)))
    assert "TIMESTAMP_FAILED" in result.blocking_reasons


def test_a_required_timestamp_must_be_there():
    signer = _signer()
    policy = _vp(
        trust_store=_store(signer), require_verified_timestamp=True, timestamp_verifier=_tsa(ISSUED)
    )
    assert "TIMESTAMP_REQUIRED" in _blocking(_stmt(signer), policy)


def test_audience_and_high_assurance():
    signer = _signer()
    store = _store(signer)
    assert _blocking(
        _stmt(signer, audience=["buyer"]), _vp(trust_store=store, verifier_id="other")
    ) == ("AUDIENCE_MISMATCH",)
    assert verify(
        _stmt(signer, audience=["buyer"]), _vp(trust_store=store, verifier_id="buyer")
    ).accepted


def test_future_dated_and_too_old():
    signer = _signer()
    store = _store(signer)
    policy = _vp(trust_store=store, max_age=timedelta(days=30))
    assert "REPORT_FROM_FUTURE" in _blocking(
        _stmt(signer, issued_at=NOW + timedelta(hours=1)), policy
    )
    assert "REPORT_TOO_OLD" in _blocking(_stmt(signer, issued_at=NOW - timedelta(days=31)), policy)


def test_replay_is_recorded_per_key_and_run_id(tmp_path):
    signer = _signer()
    cache = SqliteReplayCache(tmp_path / "replay.sqlite")
    policy = _vp(
        trust_store=_store(signer),
        replay_mode="record",
        replay_cache=cache,
        max_age=timedelta(days=30),
    )
    env = _stmt(signer)
    first = verify(env, policy)
    assert first.accepted and first.consumption == "RECORDED_LOCAL"
    assert verify(parse_ai_run_v2(env.to_json()), policy).blocking_reasons == ("REPLAY_DETECTED",)
    # The keyid hint and the base64 alphabet are not part of the identity: the same signed statement is a replay.
    document = env.to_dict()
    document["signatures"][0]["keyid"] = "other-hint"
    document["payload"] = base64.urlsafe_b64encode(env.payload).decode()
    assert verify(parse_ai_run_v2(document), policy).blocking_reasons == ("REPLAY_DETECTED",)


def test_a_v1_report_and_a_v2_statement_share_the_replay_identity(tmp_path):
    signer = _signer()
    run = str(uuid.uuid4())
    cache = SqliteReplayCache(tmp_path / "replay.sqlite")
    policy = _vp(
        trust_store=_store(signer),
        replay_mode="record",
        replay_cache=cache,
        max_age=timedelta(days=30),
    )
    v1 = ai_run_envelope(
        signer=signer,
        deployment_id="lab-prod",
        subject={"name": "model-x", "sha256": "a" * 64},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": "b" * 64}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": 0.93,
                "unit": "fraction",
                "method": "m",
                "dataset": "holdout",
            }
        ],
        audit_run_id=run,
        issued_at=ISSUED,
    )
    assert verify(v1, policy).accepted
    assert verify(_stmt(signer, audit_run_id=run), policy).blocking_reasons == ("REPLAY_DETECTED",)


def test_a_hand_built_object_cannot_answer_for_its_bytes_in_any_profile():
    signer = _signer()
    env = _stmt(signer)
    policy = _vp(trust_store=_store(signer))

    class Hint(str):
        pass

    for bad in (
        dataclasses.replace(env, payload=bytearray(env.payload)),
        dataclasses.replace(env, keyid=Hint("lab-1")),
        dataclasses.replace(env, payload=b"{}"),
        dataclasses.replace(env, payload_type="text/plain"),
        dataclasses.replace(env, signature=env.signature[:63]),
        dataclasses.replace(env, timestamps=[{"issuer": "t", "tokenB64": "AAAA", "issuedAt": "x"}]),
    ):
        result = verify(bad, policy)
        assert result.blocking_reasons == ("MALFORMED_ENVELOPE",) and not result.accepted


# --- verify_trusted and the buyer's policy --------------------------------------------


@pytest.mark.parametrize("form", ["object", "text", "bytes", "mapping"])
def test_verify_trusted_accepts_every_form(form):
    signer = _signer()
    env = _stmt(signer)
    report = {
        "object": env,
        "text": env.to_json(),
        "bytes": env.to_json().encode(),
        "mapping": env.to_dict(),
    }[form]
    verdict = verify_trusted(report, _store(signer), policy=_vp())
    assert verdict.verdict is TrustVerdict.TRUSTED


def test_verify_trusted_refuses_a_malformed_statement_without_raising():
    signer = _signer()
    document = _mutate_statement(_pred(note="x"))
    verdict = verify_trusted(document, _store(signer), policy=_vp())
    assert verdict.verdict is TrustVerdict.INVALID and verdict.reasons == ("MALFORMED_REPORT",)


POLICY = parse_policy(
    {
        "policy_version": 1,
        "require": [
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "comparison": ">=",
                "threshold": 0.9,
            }
        ],
    }
)


def test_the_buyer_policy_reads_a_v2_statement():
    signer = _signer()
    store = _store(signer)
    good = evaluate_evidence(
        _stmt(signer).to_json(), store, POLICY, verification_policy=_vp(), now=NOW
    )
    assert good.accepted and good.reasons == ()
    low = evaluate_evidence(
        _stmt(signer, value=0.5), store, POLICY, verification_policy=_vp(), now=NOW
    )
    assert low.reasons == ("RULE_0_THRESHOLD_NOT_MET",)


def test_the_buyer_policy_matches_subject_and_dataset_digests():
    signer = _signer()
    store = _store(signer)
    policy = parse_policy(
        {
            "policy_version": 1,
            "subject_sha256": "a" * 64,
            "require": [
                {
                    "kind": "evaluation_metric",
                    "metric": "accuracy",
                    "comparison": ">=",
                    "threshold": 0.9,
                    "dataset_sha256": "b" * 64,
                }
            ],
        }
    )
    assert evaluate_evidence(
        _stmt(signer), store, policy, verification_policy=_vp(), now=NOW
    ).accepted
    other = parse_policy(
        {
            "policy_version": 1,
            "subject_sha256": "f" * 64,
            "require": [
                {
                    "kind": "evaluation_metric",
                    "metric": "accuracy",
                    "comparison": ">=",
                    "threshold": 0.9,
                }
            ],
        }
    )
    assert evaluate_evidence(
        _stmt(signer), store, other, verification_policy=_vp(), now=NOW
    ).reasons == ("SUBJECT_MISMATCH",)


def _v1_report(signer: rf.Signer, value: float, **kw: Any) -> Any:
    return ai_run_envelope(
        signer=signer,
        deployment_id="lab-prod",
        subject={"name": "model-x", "sha256": "a" * 64},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": "b" * 64}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": value,
                "unit": "fraction",
                "method": "m",
                "dataset": "holdout",
            }
        ],
        issued_at=ISSUED,
        **kw,
    )


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_the_buyer_policy_judges_the_report_it_verified(version):
    """An object that reads differently each time cannot be verified as one report and judged as another."""
    signer, forger = _signer(), _signer()
    if version == "v2":
        honest: Any = _stmt(signer, value=0.5)
        forged: Any = _stmt(forger, value=0.99)
    else:
        honest, forged = _v1_report(signer, 0.5), _v1_report(forger, 0.99)
    reads: list[int] = []

    class Flipping(type(honest)):
        def to_dict(self) -> dict[str, Any]:
            reads.append(1)
            document: dict[str, Any] = (honest if len(reads) == 1 else forged).to_dict()
            return document

    fields = {f.name: getattr(honest, f.name) for f in dataclasses.fields(honest) if f.init}
    decision = evaluate_evidence(
        Flipping(**fields), _store(signer), POLICY, verification_policy=_vp(), now=NOW
    )
    assert not decision.accepted
    assert decision.reasons == ("RULE_0_THRESHOLD_NOT_MET",)
    assert len(reads) == 1


def test_the_buyer_policy_refuses_a_mapping_that_is_not_a_dict():
    signer = _signer()
    decision = evaluate_evidence(
        _MappingView(_stmt(signer).to_dict()),
        _store(signer),
        POLICY,
        verification_policy=_vp(),
        now=NOW,
    )
    assert decision.reasons == ("NOT_TRUSTED",)


def test_the_buyer_policy_refuses_what_verification_refuses():
    signer = _signer()
    decision = evaluate_evidence(
        _stmt(_signer()), _store(signer), POLICY, verification_policy=_vp(), now=NOW
    )
    assert decision.reasons == ("NOT_TRUSTED",)


# --- replay: a report the buyer's policy rejects is not used up -------------------------


def _recording(tmp_path: Path, signer: rf.Signer, **kw: Any) -> VerificationPolicy:
    return _vp(
        trust_store=_store(signer),
        replay_mode="record",
        replay_cache=SqliteReplayCache(tmp_path / "replay.sqlite"),
        max_age=timedelta(days=30),
        **kw,
    )


def _stricter() -> Any:
    rule = {"kind": "evaluation_metric", "metric": "accuracy", "comparison": ">="}
    return parse_policy({"policy_version": 1, "require": [{**rule, "threshold": 0.99}]})


@pytest.mark.parametrize("form", ["object", "text"])
def test_a_v2_statement_the_policy_rejects_is_not_recorded(tmp_path, form):
    signer = _signer()
    recording = _recording(tmp_path, signer)
    env = _stmt(signer)
    report: Any = env if form == "object" else env.to_json()

    def decide(policy: Any) -> Any:
        return evaluate_evidence(
            report, _store(signer), policy, verification_policy=recording, now=NOW
        )

    for _ in range(2):
        rejected = decide(_stricter())
        assert rejected.reasons == ("RULE_0_THRESHOLD_NOT_MET",)
        assert rejected.verification.result.consumption == "CHECKED_NOT_CONSUMED"
    accepted = decide(POLICY)
    assert accepted.accepted and accepted.verification.result.consumption == "RECORDED_LOCAL"
    again = decide(POLICY)
    assert again.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in again.verification.reasons


def test_a_v2_statement_recorded_during_the_decision_is_refused(tmp_path, monkeypatch):
    """Another verifier records the statement between the two verifications: it is accepted once, not twice."""
    signer = _signer()
    recording = _recording(tmp_path, signer)
    env = _stmt(signer)
    calls: list[str] = []

    def racing(report: Any, store: TrustStore, *, policy: Any) -> Any:
        calls.append(policy.replay_mode)
        verdict = verify_trusted(report, store, policy=policy)
        if len(calls) == 1:
            assert verify(env, recording).accepted
        return verdict

    monkeypatch.setattr("regaudit_fhe.evidence_policy.verify_trusted", racing)
    decision = evaluate_evidence(
        env, _store(signer), POLICY, verification_policy=recording, now=NOW
    )
    assert calls == ["check", "record"]
    assert decision.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in decision.verification.reasons


@pytest.mark.parametrize("version", ["v1", "v2"])
def test_a_changing_object_is_read_once_when_replays_are_recorded(tmp_path, version):
    signer = _signer()
    make: Any = _v1_report if version == "v1" else (lambda s, value: _stmt(s, value=value))
    honest, other = make(signer, 0.93), make(signer, 0.5)
    reads: list[int] = []

    class Flipping(type(honest)):
        def to_dict(self) -> dict[str, Any]:
            reads.append(1)
            document: dict[str, Any] = (honest if len(reads) == 1 else other).to_dict()
            return document

    fields = {f.name: getattr(honest, f.name) for f in dataclasses.fields(honest) if f.init}
    recording = _recording(tmp_path, signer)
    assert evaluate_evidence(
        Flipping(**fields), _store(signer), POLICY, verification_policy=recording, now=NOW
    ).accepted
    assert len(reads) == 1
    # What was recorded is the report the policy judged.
    assert verify(honest, recording).blocking_reasons == ("REPLAY_DETECTED",)
    assert verify(other, recording).accepted


@pytest.mark.parametrize("through", ["verify", "evaluate_evidence"])
@pytest.mark.parametrize("order", [("v1", "v2"), ("v2", "v1")])
def test_v1_and_v2_with_one_key_and_run_id_count_as_one_report(tmp_path, order, through):
    signer = _signer()
    run_id = str(uuid.uuid4())
    recording = _recording(tmp_path, signer)
    reports: dict[str, Any] = {
        "v1": _v1_report(signer, 0.93, audit_run_id=run_id),
        "v2": _stmt(signer, audit_run_id=run_id),
    }

    def reasons(report: Any) -> tuple[str, ...]:
        if through == "verify":
            return verify(report, recording).blocking_reasons
        decision = evaluate_evidence(
            report, _store(signer), POLICY, verification_policy=recording, now=NOW
        )
        assert decision.verification is not None
        return () if decision.accepted else decision.verification.reasons

    first, second = (reports[v] for v in order)
    assert reasons(first) == ()
    assert reasons(second) == ("REPLAY_DETECTED",)
    # Another run id is another report, in either format.
    assert reasons(_stmt(signer)) == ()
    assert reasons(_v1_report(signer, 0.93)) == ()


# --- the command line ------------------------------------------------------------------


def _cli(capsys: Any, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


class _Buyer:
    """An issuer's v2 statement, its public key, and the buyer's store and policy files."""

    def __init__(self, folder: Path, signer: rf.Signer) -> None:
        self.dir = folder
        self.signer = signer
        self.fingerprint = spki_fingerprint(signer.public_key_pem())
        self.store = str(folder / "store.json")
        self.public_key = self.write("lab.pub", signer.public_key_pem())
        self.report = self.write("report.json", self.statement())
        self.policy = self.write("policy.json", json.dumps(self.rules(0.9)))

    def write(self, name: str, text: str) -> str:
        path = self.dir / name
        path.write_text(text)
        # Whatever the umask: a strict profile refuses a policy that others can change.
        path.chmod(0o600)
        return str(path)

    def statement(self, **kw: Any) -> str:
        kw.setdefault("issued_at", datetime.now(UTC) - timedelta(minutes=1))
        return _stmt(self.signer, **kw).to_json()

    @staticmethod
    def rules(threshold: float) -> dict[str, Any]:
        return {
            "policy_version": 1,
            "allowed_key_ids": ["lab-1"],
            "max_age_days": 30,
            "subject_sha256": "a" * 64,
            "require": [
                {
                    "kind": "evaluation_metric",
                    "metric": "accuracy",
                    "comparison": ">=",
                    "threshold": threshold,
                    "unit": "fraction",
                    "dataset_sha256": "b" * 64,
                }
            ],
        }

    def enrol(self, capsys: Any, *extra: str) -> None:
        code, _, err = _cli(
            capsys, "trust", "add", "--store", self.store, "--key-id", "lab-1", "--issuer", "eval-lab",
            "--public-key", self.public_key, "--fingerprint", self.fingerprint, *extra,
        )  # fmt: skip
        assert code == 0, err

    def evaluate(self, capsys: Any, *extra: str, **files: str) -> tuple[int, str, str]:
        return _cli(
            capsys, "evaluate", "-i", files.get("report", self.report), "--trusted-keys", self.store,
            "--policy", files.get("policy", self.policy), *extra,
        )  # fmt: skip

    def verify(self, capsys: Any, *extra: str) -> tuple[int, str, str]:
        return _cli(capsys, "verify", "-i", self.report, "--trusted-keys", self.store, *extra)


@pytest.fixture
def buyer(tmp_path: Path) -> _Buyer:
    return _Buyer(tmp_path, _signer())


def test_cli_evaluate_accepts_and_rejects_a_v2_statement(capsys, buyer):
    buyer.enrol(capsys, "--primitive", "ai_run")
    code, out, err = buyer.evaluate(capsys)
    assert code == 0, err
    decision = json.loads(out)
    assert decision["accepted"] is True and decision["reasons"] == []
    assert decision["report_sha256"] == hashlib.sha256(Path(buyer.report).read_bytes()).hexdigest()
    low = buyer.write("low.json", buyer.statement(value=0.5))
    code, out, _ = buyer.evaluate(capsys, report=low)
    assert code == 1 and json.loads(out)["reasons"] == ["RULE_0_THRESHOLD_NOT_MET"]


def test_cli_evaluate_records_a_v2_statement_only_when_it_accepts_it(capsys, buyer):
    buyer.enrol(capsys, "--primitive", "ai_run")
    strict = buyer.write("strict.json", json.dumps(buyer.rules(0.99)))
    record = (
        "--profile", "confidential", "--max-age-seconds", "3600",
        "--replay-db", str(buyer.dir / "replay.db"), "--replay-mode", "record",
    )  # fmt: skip
    code, out, _ = buyer.evaluate(capsys, *record, policy=strict)
    assert code == 1 and json.loads(out)["reasons"] == ["RULE_0_THRESHOLD_NOT_MET"]
    code, _, err = buyer.evaluate(capsys, *record)
    assert code == 0, err
    code, out, err = buyer.evaluate(capsys, *record)
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"]
    assert "already recorded in --replay-db" in err


def test_cli_evaluate_refuses_a_malformed_v2_statement_with_exit_2(capsys, buyer):
    buyer.enrol(capsys, "--primitive", "ai_run")
    bad = buyer.write("bad.json", json.dumps(_mutate_statement(_pred(note="x"))))
    code, out, err = buyer.evaluate(capsys, report=bad)
    assert code == 2 and out == "" and "malformed report" in err


def test_cli_evaluate_refuses_an_edited_v2_statement(capsys, buyer):
    buyer.enrol(capsys, "--primitive", "ai_run")
    document = json.loads(Path(buyer.report).read_text())
    payload = base64.b64decode(document["payload"])
    assert b"0.93" in payload
    document["payload"] = base64.b64encode(payload.replace(b"0.93", b"0.99")).decode()
    edited = buyer.write("edited.json", json.dumps(document))
    code, out, _ = buyer.evaluate(capsys, report=edited)
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"]


def test_cli_trust_scope_decides_whether_a_v2_statement_is_trusted(capsys, buyer):
    buyer.enrol(capsys)  # the six audit primitives, not ai_run
    code, out, err = buyer.verify(capsys)
    assert code == 1 and json.loads(out)["reason"] == "PRIMITIVE_NOT_ALLOWED"
    assert "trust scope" in err
    assert buyer.evaluate(capsys)[0] == 1

    def scope(*option: str) -> None:
        code, _, err = _cli(
            capsys, "trust", "scope", "--store", buyer.store, "--key-id", "lab-1",
            "--fingerprint", buyer.fingerprint, *option,
        )  # fmt: skip
        assert code == 0, err

    scope("--primitive", "ai_run")
    code, out, err = buyer.verify(capsys)
    assert code == 0, err
    assert json.loads(out)["trust_status"] == "TRUSTED"
    assert buyer.evaluate(capsys)[0] == 0
    scope("--all-audit-primitives")
    code, out, _ = buyer.verify(capsys)
    assert code == 1 and json.loads(out)["reason"] == "PRIMITIVE_NOT_ALLOWED"
    assert buyer.evaluate(capsys)[0] == 1


@pytest.mark.parametrize("extra", [(), ("--allow-self-signed",)])
def test_cli_verify_of_a_v2_statement_needs_a_trust_store(capsys, buyer, extra):
    code, out, err = _cli(capsys, "verify", "-i", buyer.report, *extra)
    assert code == 2 and out == ""
    assert "carries no key" in err and "--trusted-keys" in err


def test_cli_verify_shows_the_versioned_answer_for_a_v2_statement(capsys, buyer):
    buyer.enrol(capsys, "--primitive", "ai_run")
    code, out, err = buyer.verify(capsys, "--response-format", "v2")
    assert code == 0, err
    assert "Encrypted execution not established." in out


@pytest.mark.parametrize("mode", ["advisory", "required"])
def test_the_revocation_gate_refuses_a_v2_statement(tmp_path, mode):
    """It has not been designed for this format, so it says so instead of failing on a missing field."""
    signer = _signer()
    ctx = gate.RevocationContext(mode, FileStateStore(str(tmp_path / "state")), {})
    with pytest.raises(PolicyError, match="ai_run v2"):
        gate.verify_with_revocation(_stmt(signer), _vp(trust_store=_store(signer)), ctx)


def test_a_passphrase_encrypted_key_signs_a_v2_statement(capsys, tmp_path):
    secret = tmp_path / "passphrase"
    secret.write_text("correct horse battery staple 7")
    secret.chmod(0o600)
    key = tmp_path / "lab.key"
    code, _, err = _cli(
        capsys, "keygen", "--key-id", "lab-1", "--issuer", "eval-lab", "--private-key", str(key),
        "--public-key", str(tmp_path / "new.pub"), "--passphrase-file", str(secret),
    )  # fmt: skip
    assert code == 0, err
    pem = key.read_bytes()
    assert b"ENCRYPTED PRIVATE KEY" in pem
    for password in (None, b"wrong"):  # no statement without the passphrase
        with pytest.raises((TypeError, ValueError)):
            rf.Signer.from_pem(
                issuer="eval-lab", key_id="lab-1", private_pem=pem, password=password
            )
    signer = rf.Signer.from_pem(
        issuer="eval-lab", key_id="lab-1", private_pem=pem, password=secret.read_bytes()
    )
    assert signer.public_key_pem() == (tmp_path / "new.pub").read_text()
    lab = _Buyer(tmp_path, signer)
    lab.enrol(capsys, "--primitive", "ai_run")
    code, out, err = lab.evaluate(capsys)
    assert code == 0, err
    assert json.loads(out)["accepted"] is True
