"""Deterministic test vectors for ``ai_run`` v2 (in-toto Statement v1 in a DSSE envelope).

Run ``python tests/vectors/ai_run_v2/generate.py`` to (re)write ``vectors.json``. ``tests/test_ai_run_v2.py``
regenerates them in memory and compares byte for byte, checks golden constants that are duplicated there on
purpose, and checks every case against its expected outcome.

The expected outcome of each case is written here by hand, not computed. ``render()`` refuses to produce a file in
which the library disagrees with any of them.

The signing key is the secret key of RFC 8032 section 7.1, TEST 1. It is a published test key, not a secret, and
must never be trusted anywhere. Its public key is a known answer from the RFC.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import regaudit_fhe as rf
from regaudit_fhe.ai_run_v2 import (
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    STATEMENT_TYPE,
    ai_run_statement_v2,
    pae,
    parse_ai_run_v2,
)
from regaudit_fhe.canonical import CanonicalError, canonical_bytes
from regaudit_fhe.report_v2 import EnvelopeFormatError, public_key_fingerprint
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.verification import VerificationPolicy, verify

HERE = Path(__file__).parent
RFC8032_TEST1_SECRET = bytes.fromhex(
    "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
)
ISSUER = "vector-issuer"
KEY_ID = "vector-key-1"
DEPLOYMENT = "vector-deployment"
VERIFIER = "vector-verifier"
RUN_ID = "6f1c2a7e-3b4d-4e8f-9a0b-1c2d3e4f5a6b"
ISSUED = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
MAX_AGE_DAYS = 30

SUBJECT = {
    "name": "income-classifier.onnx",
    "digest": {"sha256": hashlib.sha256(b"illustrative model weights").hexdigest()},
}
INPUTS = [
    {
        "role": "evaluation_dataset",
        "resource": {
            "name": "adult-test",
            "digest": {"sha256": hashlib.sha256(b"illustrative adult test split").hexdigest()},
            "uri": "https://archive.ics.uci.edu/dataset/2/adult",
        },
        "version": "UCI Adult, test split",
    },
    {
        "role": "configuration",
        "resource": {
            "name": "eval-config.json",
            "digest": {"sha256": hashlib.sha256(b"illustrative eval config").hexdigest()},
        },
    },
    {
        "role": "code",
        "resource": {
            "name": "evaluate.py",
            "digest": {"gitCommit": hashlib.sha1(b"illustrative eval code").hexdigest()},  # noqa: S324
        },
    },
]
RUNTIME = {
    "packages": [{"name": "scikit-learn", "version": "1.7.2"}],
    "properties": {"python": "3.12.8", "platform": "linux-x86_64"},
}
CLAIMS = [
    {
        "kind": "evaluation_metric",
        "metric": "accuracy",
        "value": 0.8512,
        "unit": "fraction",
        "method": "share of correct predictions at threshold 0.5",
        "dataset": "adult-test",
        "sampleSize": 16281,
        "interval": {
            "lower": 0.8457,
            "upper": 0.8566,
            "level": 0.95,
            "method": "Wilson score interval",
        },
    },
    {
        "kind": "evaluation_metric",
        "metric": "statistical_parity_difference",
        "value": 0.0712,
        "unit": "absolute difference",
        "method": "difference in positive-prediction rate between the two values of the sex attribute",
        "dataset": "adult-test",
        "sampleSize": 16281,
    },
]


def signer() -> rf.Signer:
    priv = Ed25519PrivateKey.from_private_bytes(RFC8032_TEST1_SECRET)
    return rf.Signer(issuer=ISSUER, key_id=KEY_ID, private_key=priv, public_key=priv.public_key())


def trust_store() -> TrustStore:
    s = signer()
    return TrustStore.from_dict(
        {
            "entries": {
                KEY_ID: {
                    "issuer": ISSUER,
                    "public_key_pem": s.public_key_pem(),
                    "status": "active",
                    "primitives": ["ai_run"],
                    "deployments": [DEPLOYMENT],
                }
            }
        }
    )


def policy() -> VerificationPolicy:
    return VerificationPolicy(
        trust_store=trust_store(),
        verifier_id=VERIFIER,
        max_age=timedelta(days=MAX_AGE_DAYS),
        now=lambda: NOW,
    )


def full_statement() -> dict[str, Any]:
    """The statement of the ``valid_full`` case, as the producer builds it."""
    statement: dict[str, Any] = json.loads(full_envelope().payload)
    return statement


def full_envelope():
    return ai_run_statement_v2(
        signer=signer(),
        deployment_id=DEPLOYMENT,
        subject=SUBJECT,
        inputs=INPUTS,
        claims=CLAIMS,
        runtime=RUNTIME,
        audit_run_id=RUN_ID,
        audience=[VERIFIER],
        issued_at=ISSUED,
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _signed(payload: bytes, *, keyid: str = KEY_ID) -> dict[str, Any]:
    """A DSSE envelope over ``payload`` bytes, signed with the vector key (no validation)."""
    sig = signer().sign(pae(PAYLOAD_TYPE, payload))
    return {
        "payloadType": PAYLOAD_TYPE,
        "payload": _b64(payload),
        "signatures": [{"keyid": keyid, "sig": _b64(sig)}],
    }


def _with(change) -> dict[str, Any]:
    """Sign a modified copy of the full statement (canonical bytes, no validation)."""
    statement = copy.deepcopy(full_statement())
    change(statement)
    return _signed(canonical_bytes(statement))


def _set_pred(**fields):
    def change(statement: dict[str, Any]) -> None:
        statement["predicate"].update(fields)

    return change


def cases() -> list[dict[str, Any]]:
    full = full_envelope().to_dict()
    minimal = ai_run_statement_v2(
        signer=signer(),
        deployment_id=DEPLOYMENT,
        subject=SUBJECT,
        inputs=[],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": 1,
                "unit": "fraction",
                "method": "m",
            }
        ],
        audit_run_id=RUN_ID,
        issued_at=ISSUED,
    ).to_dict()

    hint = copy.deepcopy(full)
    hint["signatures"][0]["keyid"] = "someone-else"

    url = copy.deepcopy(full)
    url["payload"] = base64.urlsafe_b64encode(base64.b64decode(full["payload"])).decode("ascii")
    url["signatures"][0]["sig"] = base64.urlsafe_b64encode(
        base64.b64decode(full["signatures"][0]["sig"])
    ).decode("ascii")
    assert url != full, "the URL-safe case must differ from the standard encoding"

    changed = copy.deepcopy(full)
    changed["payload"] = _b64(
        base64.b64decode(full["payload"]).replace(b'"value":0.8512', b'"value":0.9512')
    )

    reser = copy.deepcopy(full)
    reser["payload"] = _b64(json.dumps(full_statement(), indent=1).encode("utf-8"))

    extra_fields = copy.deepcopy(full)
    extra_fields["unknownEnvelopeField"] = "ignored"
    extra_fields["signatures"][0]["unknownSignatureField"] = "ignored"

    two = copy.deepcopy(full)
    two["signatures"].append(copy.deepcopy(full["signatures"][0]))

    other_type = copy.deepcopy(full)
    other_type["payloadType"] = "application/vnd.in-toto.ai-run+json"

    short_sig = copy.deepcopy(full)
    short_sig["signatures"][0]["sig"] = _b64(bytes(63))

    dup_payload = base64.b64decode(full["payload"]).replace(
        b'"value":0.8512', b'"value":0.8512,"value":0.99', 1
    )

    other_key = Ed25519PrivateKey.from_private_bytes(
        hashlib.sha256(b"ai-run-v2 vector other key").digest()
    )
    other_pem = rf.Signer(
        issuer="x", key_id="x", private_key=other_key, public_key=other_key.public_key()
    )

    def old(statement: dict[str, Any]) -> None:
        statement["_type"] = "https://in-toto.io/Statement/v0.1"

    def other_predicate(statement: dict[str, Any]) -> None:
        statement["predicateType"] = "https://example.invalid/other/v1"

    def unknown_field(statement: dict[str, Any]) -> None:
        statement["predicate"]["note"] = "x"

    def big_int(statement: dict[str, Any]) -> None:
        statement["predicate"]["claims"][0]["sampleSize"] = 2**53

    def dataset_git(statement: dict[str, Any]) -> None:
        statement["predicate"]["inputs"][0]["resource"]["digest"] = {"gitCommit": "a" * 40}

    def newline_digest(statement: dict[str, Any]) -> None:
        # A regex anchored with `$` also matches before a final newline; the whole value must be hex.
        statement["subject"][0]["digest"]["sha256"] += "\n"

    ok = {"parse": "ok", "trust_status": "TRUSTED", "blocking_reasons": []}

    def refused(*codes: str) -> dict[str, Any]:
        return {"parse": "ok", "trust_status": "INVALID", "blocking_reasons": list(codes)}

    def unparsable(code: str) -> dict[str, Any]:
        return {"parse": code}

    return [
        {"name": "valid_full", "envelope": full, "expect": ok},
        {"name": "valid_minimal", "envelope": minimal, "expect": ok},
        {"name": "keyid_hint_changed", "envelope": hint, "expect": ok},
        {"name": "url_safe_base64", "envelope": url, "expect": ok},
        {"name": "unknown_envelope_fields_ignored", "envelope": extra_fields, "expect": ok},
        {
            "name": "payload_changed_after_signing",
            "envelope": changed,
            "expect": refused("SIGNATURE_INVALID"),
        },
        {"name": "payload_reserialised", "envelope": reser, "expect": refused("SIGNATURE_INVALID")},
        {
            "name": "fingerprint_of_another_key",
            "envelope": _with(
                _set_pred(publicKeyFingerprint=public_key_fingerprint(other_pem.public_key_pem()))
            ),
            "expect": refused("FINGERPRINT_MISMATCH"),
        },
        {
            "name": "key_id_not_in_trust_store",
            "envelope": _with(_set_pred(keyId="vector-key-unknown")),
            "expect": refused("ISSUER_UNKNOWN"),
        },
        {
            "name": "issuer_not_the_entry_issuer",
            "envelope": _with(_set_pred(issuer="another-issuer")),
            "expect": refused("ISSUER_MISMATCH"),
        },
        {
            "name": "deployment_not_allowed",
            "envelope": _with(_set_pred(deploymentId="another-deployment")),
            "expect": refused("DEPLOYMENT_NOT_ALLOWED"),
        },
        {
            "name": "audience_without_this_verifier",
            "envelope": _with(_set_pred(audience=["someone-else"])),
            "expect": refused("AUDIENCE_MISMATCH"),
        },
        {
            "name": "older_than_max_age",
            "envelope": _with(_set_pred(issuedAt="2026-10-01T12:00:00Z")),
            "expect": refused("REPORT_TOO_OLD"),
        },
        {"name": "two_signatures", "envelope": two, "expect": unparsable("BAD_VALUE")},
        {
            "name": "payload_type_with_predicate",
            "envelope": other_type,
            "expect": unparsable("BAD_VALUE"),
        },
        {"name": "signature_63_bytes", "envelope": short_sig, "expect": unparsable("BAD_VALUE")},
        {"name": "statement_v0_1", "envelope": _with(old), "expect": unparsable("BAD_VALUE")},
        {
            "name": "other_predicate_type",
            "envelope": _with(other_predicate),
            "expect": unparsable("BAD_VALUE"),
        },
        {
            "name": "unknown_predicate_field",
            "envelope": _with(unknown_field),
            "expect": unparsable("UNKNOWN_FIELD"),
        },
        {
            "name": "issued_at_with_offset",
            "envelope": _with(_set_pred(issuedAt="2026-12-01T12:00:00+00:00")),
            "expect": unparsable("BAD_VALUE"),
        },
        {
            "name": "integer_beyond_2_53",
            "envelope": _with(big_int),
            "expect": unparsable("BAD_VALUE"),
        },
        {
            "name": "dataset_identified_by_git_commit",
            "envelope": _with(dataset_git),
            "expect": unparsable("UNKNOWN_FIELD"),
        },
        {
            "name": "subject_digest_with_trailing_newline",
            "envelope": _with(newline_digest),
            "expect": unparsable("BAD_VALUE"),
        },
        {
            "name": "duplicate_key_in_payload",
            "envelope": _signed(dup_payload),
            "expect": unparsable("CANONICAL"),
        },
    ]


def outcome(document: dict[str, Any]) -> dict[str, Any]:
    """What the library makes of one case."""
    try:
        env = parse_ai_run_v2(document)
    except EnvelopeFormatError as exc:
        return {"parse": exc.code}
    except CanonicalError:
        return {"parse": "CANONICAL"}
    result = verify(env, policy())
    return {
        "parse": "ok",
        "trust_status": result.trust_status,
        "blocking_reasons": list(result.blocking_reasons),
    }


def render() -> str:
    full = full_envelope()
    s = signer()
    built = cases()
    for case in built:
        got = outcome(case["envelope"])
        if got != case["expect"]:
            raise AssertionError(f"{case['name']}: expected {case['expect']}, library gives {got}")
    doc = {
        "about": (
            "ai_run v2 test vectors: in-toto Statement v1 in DSSE, pure Ed25519. Signed with the RFC 8032 "
            "section 7.1 TEST 1 key, a published test key that must never be trusted. Each case gives the "
            "envelope and the expected outcome under the policy below."
        ),
        "statement_type": STATEMENT_TYPE,
        "predicate_type": PREDICATE_TYPE,
        "payload_type": PAYLOAD_TYPE,
        "key": {
            "rfc8032_test1_secret_hex": RFC8032_TEST1_SECRET.hex(),
            "public_key_pem": s.public_key_pem(),
            "public_key_fingerprint": public_key_fingerprint(s.public_key_pem()),
        },
        "trust_store_entry": {
            "key_id": KEY_ID,
            "issuer": ISSUER,
            "status": "active",
            "primitives": ["ai_run"],
            "deployments": [DEPLOYMENT],
        },
        "verification_policy": {
            "profile": "development",
            "verifier_id": VERIFIER,
            "max_age_days": MAX_AGE_DAYS,
            "now": NOW.isoformat().replace("+00:00", "Z"),
        },
        "golden": {
            "pae_sha256": hashlib.sha256(full.pae()).hexdigest(),
            "sealed_digest_hex": full.sealed_digest().hex(),
            "signature_b64": _b64(full.signature),
            "payload_sha256": hashlib.sha256(full.payload).hexdigest(),
        },
        "cases": built,
    }
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    (HERE / "vectors.json").write_text(render(), encoding="utf-8")
    print(f"wrote {HERE / 'vectors.json'}")
