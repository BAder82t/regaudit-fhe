"""Hostile ``ai_run`` v2 inputs against every verification profile.

Each case starts from a statement that is accepted, changes one thing, and requires a refusal from ``verify_trusted``
and from ``evaluate_evidence``. Every case then presents the original statement, which must still be accepted: a
refused input must not use up the replay identity, and a test whose starting point is refused would prove nothing.

Signatures are made with a pre-authentication encoding written out here from the DSSE specification, so a payload can
be signed that the library's own producer would refuse to build. Synthetic keys and values only.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import re
import threading
import unicodedata
import uuid
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import regaudit_fhe as rf
from regaudit_fhe._keys import spki_fingerprint
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.ai_run_v2 import AiRunStatementV2, ai_run_statement_v2, parse_ai_run_v2
from regaudit_fhe.canonical import CanonicalError
from regaudit_fhe.cli import main
from regaudit_fhe.evidence_policy import PolicyDecision, evaluate_evidence, parse_policy
from regaudit_fhe.replay import SqliteReplayCache
from regaudit_fhe.report_v2 import EnvelopeFormatError
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.trusted import TrustedVerification, TrustVerdict, verify_trusted
from regaudit_fhe.verification import (
    TimestampEvidence,
    TrustHistory,
    VerificationPolicy,
    verify,
)

UTC = timezone.utc
ISSUED = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
NOW = datetime(2026, 12, 2, 12, 0, tzinfo=UTC)
PAYLOAD_TYPE = "application/vnd.in-toto+json"
PROFILES = ("development", "confidential", "high-assurance", "secure-v1")
MALFORMED = ("MALFORMED_REPORT",)
ASTRAL = "\U0001f600"  # one code point, two UTF-16 units, four UTF-8 bytes

POLICY = parse_policy(
    {
        "policy_version": 1,
        "allowed_issuers": ["eval-lab"],
        "subject_sha256": "a" * 64,
        "require": [
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "comparison": ">=",
                "threshold": 0.9,
                "unit": "fraction",
                "dataset_sha256": "b" * 64,
            }
        ],
    }
)


# --- a small world: one issuer, one buyer, one profile ----------------------------------


def _pae(payload_type: str, payload: bytes) -> bytes:
    kind = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(kind), kind, len(payload), payload)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _sign(
    signer: rf.Signer, payload: bytes, *, payload_type: str = PAYLOAD_TYPE, keyid: str = "lab-1"
) -> dict[str, Any]:
    return {
        "payloadType": payload_type,
        "payload": _b64(payload),
        "signatures": [{"keyid": keyid, "sig": _b64(signer.sign(_pae(payload_type, payload)))}],
    }


class World:
    def __init__(self, folder: Path, profile: str) -> None:
        self.folder = folder
        self.profile = profile
        self.signer = rf.Signer.generate(issuer="eval-lab", key_id="lab-1")
        self.cache = SqliteReplayCache(folder / "replay.sqlite")
        self.run_id = str(uuid.uuid4())
        self.env = self.statement(audit_run_id=self.run_id)

    def statement(self, *, value: float = 0.93, **kw: Any) -> AiRunStatementV2:
        kw.setdefault("issued_at", ISSUED)
        kw.setdefault("audience", ["buyer"])
        return ai_run_statement_v2(
            signer=self.signer,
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

    def store(self, **over: Any) -> TrustStore:
        entry: dict[str, Any] = {
            "issuer": "eval-lab",
            "public_key_pem": self.signer.public_key_pem(),
            "status": "active",
            "primitives": ["ai_run"],
            "deployments": ["lab-prod"],
            **over,
        }
        return TrustStore.from_dict(
            {"entries": {"lab-1": {k: v for k, v in entry.items() if v is not None}}}
        )

    def policy(self, store: TrustStore | None = None, **kw: Any) -> VerificationPolicy:
        kw.setdefault("verifier_id", "buyer")
        kw.setdefault("replay_mode", "record")
        return VerificationPolicy(
            profile=self.profile,
            trust_store=store if store is not None else self.store(),
            max_age=timedelta(days=30),
            replay_cache=self.cache,
            now=lambda: NOW,
            **kw,
        )

    def trusted(
        self, report: Any, store: TrustStore | None = None, **kw: Any
    ) -> TrustedVerification:
        store = store if store is not None else self.store()
        return verify_trusted(report, store, policy=self.policy(store, **kw))

    def refusal(self, report: Any, store: TrustStore | None = None, **kw: Any) -> tuple[str, ...]:
        """The reasons ``report`` is refused for. A verdict of TRUSTED can carry notes in ``reasons`` too."""
        verdict = self.trusted(report, store, **kw)
        assert not verdict.trusted
        return verdict.reasons

    def decide(self, report: Any, store: TrustStore | None = None, **kw: Any) -> PolicyDecision:
        store = store if store is not None else self.store()
        return evaluate_evidence(
            report, store, POLICY, verification_policy=self.policy(store, **kw), now=NOW
        )

    def refuses(self, report: Any, *codes: str, store: TrustStore | None = None, **kw: Any) -> None:
        """Both entry points refuse ``report`` for exactly ``codes``, and the honest statement is still accepted."""
        verdict = self.trusted(report, store, **kw)
        assert verdict.verdict is TrustVerdict.INVALID and not verdict.trusted
        assert verdict.reasons == codes
        decision = self.decide(report, store, **kw)
        assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)
        assert self.decide(self.env).accepted

    def resigned(self, change: Callable[[dict[str, Any]], Any]) -> dict[str, Any]:
        """The statement with ``change`` applied, properly signed by the issuer's key."""
        statement = json.loads(self.env.payload)
        change(statement)
        return _sign(self.signer, json.dumps(statement, ensure_ascii=False).encode())


@pytest.fixture(params=PROFILES)
def world(request: pytest.FixtureRequest, tmp_path: Path) -> World:
    return World(tmp_path, request.param)


@pytest.fixture
def dev(tmp_path: Path) -> World:
    return World(tmp_path, "development")


def _set(**fields: Any) -> Callable[[dict[str, Any]], None]:
    return lambda s: s["predicate"].update(fields)


# --- the signed bytes -------------------------------------------------------------------


def test_the_starting_statement_is_accepted_once(world):
    assert world.decide(world.env).accepted
    again = world.decide(world.env)
    assert again.verification is not None and again.verification.reasons == ("REPLAY_DETECTED",)


def test_a_changed_payload_is_refused(world):
    document = world.env.to_dict()
    document["payload"] = _b64(world.env.payload.replace(b"0.93", b"0.99"))
    world.refuses(document, "SIGNATURE_INVALID")


def test_the_same_statement_in_other_bytes_is_refused(world):
    document = world.env.to_dict()
    document["payload"] = _b64(world.env.payload + b" ")
    world.refuses(document, "SIGNATURE_INVALID")


def test_every_single_bit_of_the_signature_matters(dev):
    for bit in range(512):
        raw = bytearray(dev.env.signature)
        raw[bit // 8] ^= 1 << (bit % 8)
        bad = dataclasses.replace(dev.env, signature=bytes(raw))
        assert verify(bad, dev.policy()).blocking_reasons == ("SIGNATURE_INVALID",)
    assert dev.trusted(dev.env).trusted


def test_a_signature_with_the_group_order_added_is_refused(world):
    """RFC 8032 requires S < L. Without that check a second valid signature exists for the same statement."""
    order = 2**252 + 27742317777372353535851937790883648493
    s = int.from_bytes(world.env.signature[32:], "little") + order
    bad = dataclasses.replace(
        world.env, signature=world.env.signature[:32] + s.to_bytes(32, "little")
    )
    world.refuses(bad, "SIGNATURE_INVALID")


def test_a_signature_over_the_payload_without_the_pae_is_refused(world):
    document = world.env.to_dict()
    document["signatures"][0]["sig"] = _b64(world.signer.sign(world.env.payload))
    world.refuses(document, "SIGNATURE_INVALID")


def test_a_signature_made_for_another_payload_type_is_refused(world):
    document = _sign(world.signer, world.env.payload, payload_type="application/json")
    world.refuses(document, *MALFORMED)
    document["payloadType"] = PAYLOAD_TYPE
    verdict = world.trusted(document)
    assert not verdict.trusted and verdict.reasons == ("SIGNATURE_INVALID",)


@pytest.mark.parametrize(
    "payload_type",
    [
        PAYLOAD_TYPE.upper(),
        PAYLOAD_TYPE + " ",
        PAYLOAD_TYPE + "\n",
        PAYLOAD_TYPE + "; charset=utf-8",
        "\ufeff" + PAYLOAD_TYPE,
        "",
        None,
        [PAYLOAD_TYPE],
    ],
)
def test_a_payload_type_that_is_not_exactly_the_one_specified_is_refused(world, payload_type):
    document = world.env.to_dict()
    document["payloadType"] = payload_type
    world.refuses(document, *MALFORMED)


@pytest.mark.parametrize("order", ["valid first", "valid last", "same twice"])
def test_two_signatures_are_refused_even_if_one_is_valid(world, order):
    document = world.env.to_dict()
    good = document["signatures"][0]
    other = {"keyid": "lab-1", "sig": _b64(bytes(64))}
    document["signatures"] = {
        "valid first": [good, other],
        "valid last": [other, good],
        "same twice": [good, dict(good)],
    }[order]
    world.refuses(document, *MALFORMED)


# --- JSON that two readers could read differently ----------------------------------------


@pytest.mark.parametrize("name", ["payloadType", "payload", "signatures", "sig", "keyid"])
def test_a_duplicate_envelope_key_is_refused(world, name):
    text = world.env.to_json(indent=None)
    doubled = re.sub(rf'"{name}": ("[^"]*"|\[.*?\])', lambda m: f"{m[0]}, {m[0]}", text, count=1)
    assert doubled != text
    world.refuses(doubled, *MALFORMED)
    world.cache = SqliteReplayCache(world.folder / "second.sqlite")
    world.refuses(doubled.encode(), *MALFORMED)


@pytest.mark.parametrize(
    ("find", "add"),
    [
        (b'"issuer":', b'"issuer":"someone-else","issuer":'),
        (b'"value":', b'"value":0.1,"value":'),
        (b'"value":', b'"\\u0076alue":0.1,"value":'),  # the same key, spelled with an escape
        (b'"predicate":', b'"predicate":{},"predicate":'),
        (b'"sha256":', b'"sha256":"","sha256":'),
    ],
)
def test_a_duplicate_key_in_a_signed_payload_is_refused(world, find, add):
    payload = world.env.payload.replace(find, add, 1)
    assert payload != world.env.payload
    world.refuses(_sign(world.signer, payload), *MALFORMED)


@pytest.mark.parametrize(
    "payload",
    [
        lambda p: b"\xef\xbb\xbf" + p,
        lambda p: p.decode().encode("utf-16"),
        lambda p: p.replace(b"model-x", b"model-\xff"),
        lambda p: p.replace(b"model-x", b"model-\\ud800"),
        lambda p: p.replace(b"0.93", b"NaN"),
        lambda p: p.replace(b"0.93", b"Infinity"),
        lambda p: p.replace(b"0.93", b"1e999"),
        lambda p: p.replace(b"0.93", b'"0.93"'),
        lambda p: p.replace(b"0.93", b"9" * 5000),
        lambda p: p.replace(b"0.93", b"-9007199254740992"),
        lambda p: p + p,
        lambda p: p + b"\x00",
        lambda p: b"[" + p + b"]",
        lambda p: b"[" * 100_000,
        lambda p: b"null",
    ],
    ids=[
        "bom", "utf-16", "invalid utf-8", "lone surrogate", "nan", "infinity", "overflow", "string number",
        "5000 digits", "below -2^53+1", "two documents", "trailing nul", "in a list", "deep nesting", "null",
    ],
)  # fmt: skip
def test_a_signed_payload_that_is_not_strict_json_is_refused(world, payload):
    world.refuses(_sign(world.signer, payload(world.env.payload)), *MALFORMED)


def test_an_envelope_with_a_byte_order_mark_is_refused(world):
    text = world.env.to_json()
    world.refuses("\ufeff" + text, *MALFORMED)
    assert world.refusal(b"\xef\xbb\xbf" + text.encode()) == MALFORMED


def test_an_envelope_over_4_mib_is_refused_and_one_at_the_limit_is_read(world):
    limit = 4 * 1024 * 1024
    text = world.env.to_json(indent=None).encode()
    over = text + b" " * (limit + 1 - len(text))
    assert world.refusal(over) == MALFORMED
    assert world.refusal(over.decode()) == MALFORMED
    assert world.trusted(over[:-1]).trusted


def test_nesting_is_refused_beyond_64_levels(dev):
    text = dev.env.to_json(indent=None)

    def nested(levels: int) -> str:
        return text[:-1] + ', "x": ' + "[" * levels + "]" * levels + "}"

    assert dev.refusal(nested(66)) == MALFORMED
    assert dev.refusal(nested(100_000)) == MALFORMED
    assert dev.trusted(nested(60)).trusted


# --- base64 -------------------------------------------------------------------------------


def _flip_unused_bits(text: str) -> str:
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = text.rstrip("=")
    assert body != text, "needs padded text to have unused bits"
    return body[:-1] + alphabet[alphabet.index(body[-1]) ^ 1] + text[len(body) :]


BASE64_VARIANTS: dict[str, Callable[[str], Any]] = {
    "leading space": lambda t: " " + t,
    "trailing newline": lambda t: t + "\n",
    "line breaks": lambda t: "\n".join(t[i : i + 76] for i in range(0, len(t), 76)) + "\n",
    "inner space": lambda t: t[:8] + " " + t[8:],
    "no padding": lambda t: t.rstrip("="),
    "extra padding": lambda t: t + "=",
    "four extra padding": lambda t: t + "====",
    "text after padding": lambda t: t + "AAAA",
    "unused bits set": _flip_unused_bits,
    "both alphabets": lambda t: "+/-_" + t,
    "full-width letter": lambda t: chr(ord(t[0]) + 0xFEE0) + t[1:],
    "nul": lambda t: t + "\x00",
    "not a string": lambda t: [t],
    "empty": lambda t: "",
}


@pytest.mark.parametrize("field", ["payload", "sig"])
@pytest.mark.parametrize("variant", sorted(BASE64_VARIANTS))
def test_base64_that_is_not_canonical_is_refused(world, field, variant):
    # Leading spaces pad the payload to a length whose base64 ends in "==", so that unused bits exist.
    payload = world.env.payload
    payload = b" " * ((1 - len(payload)) % 3) + payload
    document = _sign(world.signer, payload)
    target = document if field == "payload" else document["signatures"][0]
    target[field] = BASE64_VARIANTS[variant](target[field])
    world.refuses(document, *MALFORMED)


def test_url_safe_base64_is_read_and_is_the_same_report(world):
    document = world.env.to_dict()
    document["payload"] = base64.urlsafe_b64encode(world.env.payload).decode()
    document["signatures"][0]["sig"] = base64.urlsafe_b64encode(world.env.signature).decode()
    assert world.trusted(document).trusted
    assert world.refusal(world.env) == ("REPLAY_DETECTED",)


@pytest.mark.parametrize(
    "variant", ["unused bits set", "no padding", "inner space", "extra padding"]
)
def test_url_safe_base64_has_one_spelling_too(world, variant):
    def url_safe(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode()

    payload = json.dumps(json.loads(world.env.payload)).encode()
    # "???" encodes to "Pz8_", so the text is outside the standard alphabet.
    payload = payload.replace(b"model-x", b"model??????")
    payload = b" " * ((1 - len(payload)) % 3) + payload
    document = _sign(world.signer, payload)
    document["payload"] = url_safe(payload)
    assert "_" in document["payload"] and document["payload"].endswith("==")
    assert world.trusted(document, replay_mode="check").trusted
    document["payload"] = BASE64_VARIANTS[variant](document["payload"])
    world.refuses(document, *MALFORMED)


# --- identity and scope ---------------------------------------------------------------------


def test_the_right_names_with_another_key_are_refused(world):
    forger = rf.Signer.generate(issuer="eval-lab", key_id="lab-1")
    document = _sign(forger, world.env.payload)  # the fingerprint in the payload is the real one
    world.refuses(document, "SIGNATURE_INVALID")


def test_a_wrong_fingerprint_is_refused_although_the_signature_is_valid(world):
    other = rf.Signer.generate(issuer="eval-lab", key_id="lab-1")
    wrong = spki_fingerprint(other.public_key_pem())
    world.refuses(world.resigned(_set(publicKeyFingerprint=wrong)), "FINGERPRINT_MISMATCH")


LOOKALIKES = {
    "cyrillic a": "ev\u0430l-lab",
    "full-width": "\uff45val-lab",
    "zero width space": "eval\u200b-lab",
    "right-to-left override": "\u202eeval-lab",
    "non-breaking hyphen": "eval\u2011lab",
    "case": "Eval-Lab",
    "trailing space": "eval-lab ",
    "trailing newline": "eval-lab\n",
    "trailing nul": "eval-lab\x00",
    "escape sequence": "eval-lab\x1b[0m",
}


@pytest.mark.parametrize("name", sorted(LOOKALIKES))
def test_an_issuer_that_only_looks_like_the_enrolled_one_is_refused(world, name):
    world.refuses(world.resigned(_set(issuer=LOOKALIKES[name])), "ISSUER_MISMATCH")


def test_identifiers_are_not_unicode_normalised(world):
    composed = unicodedata.normalize("NFC", "e\u0301quipe")
    store = world.store(issuer=composed)
    document = world.resigned(_set(issuer=unicodedata.normalize("NFD", composed)))
    assert world.refusal(document, store) == ("ISSUER_MISMATCH",)
    assert world.trusted(world.resigned(_set(issuer=composed)), store).trusted


def test_a_key_id_that_only_looks_like_the_enrolled_one_is_refused(world):
    for key_id in ("lab-1 ", "LAB-1", "l\u0430b-1", "lab-\uff11", "lab-1\n"):
        assert world.refusal(world.resigned(_set(keyId=key_id))) == ("ISSUER_UNKNOWN",)
    assert world.trusted(world.env).trusted


@pytest.mark.parametrize("keyid", ["", "lab-2", "\x1b[31m", "x" * 10_000, None])
def test_the_unsigned_keyid_neither_admits_nor_refuses(world, keyid):
    document = world.env.to_dict()
    if keyid is None:
        del document["signatures"][0]["keyid"]
    else:
        document["signatures"][0]["keyid"] = keyid
    assert world.trusted(document).trusted
    forged = world.resigned(_set(keyId="unknown"))
    forged["signatures"][0]["keyid"] = "lab-1"
    assert world.refusal(forged) == ("ISSUER_UNKNOWN",)


@pytest.mark.parametrize("keyid", [1, None, True, ["lab-1"], {"a": 1}])
def test_a_keyid_that_is_not_a_string_is_refused(world, keyid):
    document = world.env.to_dict()
    document["signatures"][0]["keyid"] = keyid
    world.refuses(document, *MALFORMED)


@pytest.mark.parametrize(
    ("over", "code"),
    [
        ({"primitives": None}, "PRIMITIVE_NOT_ALLOWED"),
        ({"primitives": ["fairness"]}, "PRIMITIVE_NOT_ALLOWED"),
        ({"deployments": ["lab-test"]}, "DEPLOYMENT_NOT_ALLOWED"),
        ({"parameter_set_pin": "d" * 64}, "PIN_MISMATCH"),
    ],
)
def test_a_key_used_outside_its_scope_is_refused(world, over, code):
    world.refuses(world.env, code, store=world.store(**over))


# --- key lifecycle and time --------------------------------------------------------------------


@pytest.mark.parametrize("retired_at", ["2026-11-30T00:00:00Z", "2026-12-02T00:00:00Z"])
def test_a_retired_key_is_refused_whatever_time_the_issuer_claims(world, retired_at):
    store = world.store(status="retired", retired_at=retired_at)
    verdict = world.trusted(world.env, store)
    assert not verdict.trusted and "KEY_RETIRED_NO_CHRONOLOGY" in verdict.reasons
    assert not world.decide(world.env, store).accepted
    assert world.decide(world.env).accepted


@pytest.mark.parametrize("since", [None, "2026-12-01T18:00:00Z"])
def test_a_compromised_key_is_refused_whatever_time_the_issuer_claims(world, since):
    store = world.store(status="compromised", compromised_from=since)
    verdict = world.trusted(world.env, store)
    assert not verdict.trusted and "KEY_COMPROMISED_NO_CHRONOLOGY" in verdict.reasons
    assert not world.decide(world.env, store).accepted
    assert world.decide(world.env).accepted


def _stamp(world: World, env: AiRunStatementV2, at: datetime) -> tuple[AiRunStatementV2, Any]:
    """``env`` with a token, and a verifier that accepts a token for exactly the digest it was made for."""

    def verifier(digest: bytes, token: bytes) -> TimestampEvidence | None:
        return TimestampEvidence(at) if token == b"ok:" + digest else None

    return env.with_timestamp(
        issuer="tsa", token=b"ok:" + env.sealed_digest(), issued_at=at
    ), verifier


@pytest.mark.parametrize("status", ["retired", "compromised"])
@pytest.mark.parametrize("minutes", [0, 1])
def test_a_token_at_or_after_the_boundary_does_not_rescue_the_key(world, status, minutes):
    boundary = datetime(2026, 12, 1, 18, 0, tzinfo=UTC)
    field = "retired_at" if status == "retired" else "compromised_from"
    store = world.store(status=status, **{field: "2026-12-01T18:00:00Z"})
    env, verifier = _stamp(world, world.env, boundary + timedelta(minutes=minutes))
    code = "SIGNED_AFTER_RETIREMENT" if status == "retired" else "SIGNED_AFTER_COMPROMISE"
    verdict = world.trusted(
        env,
        store,
        timestamp_verifier=verifier,
        trust_history=TrustHistory(as_of=NOW, authenticated=True),
    )
    assert not verdict.trusted and code in verdict.reasons


@pytest.mark.parametrize("status", ["retired", "compromised"])
def test_a_token_before_the_boundary_also_needs_a_current_key_history(world, status):
    field = "retired_at" if status == "retired" else "compromised_from"
    store = world.store(status=status, **{field: "2026-12-01T18:00:00Z"})
    env, verifier = _stamp(world, world.env, ISSUED + timedelta(minutes=1))
    histories = {
        "none": None,
        "not authenticated": TrustHistory(as_of=NOW, authenticated=False),
        "old": TrustHistory(as_of=NOW - timedelta(hours=25), authenticated=True),
        "future": TrustHistory(as_of=NOW + timedelta(hours=1), authenticated=True),
    }
    for history in histories.values():
        verdict = world.trusted(env, store, timestamp_verifier=verifier, trust_history=history)
        assert not verdict.trusted and verdict.reasons == ("TRUST_STORE_FRESHNESS_UNPROVEN",)
    current = TrustHistory(as_of=NOW, authenticated=True)
    verdict = world.trusted(env, store, timestamp_verifier=verifier, trust_history=current)
    # high-assurance accepts no retired or compromised key at all.
    assert verdict.trusted is (world.profile != "high-assurance")


@pytest.mark.parametrize(
    ("retired_at", "accepted"),
    [
        ("2026-12-01T12:00:01Z", True),
        ("2026-12-01T12:00:00Z", False),
        ("2026-12-01T11:00:00Z", False),
    ],
)
def test_the_development_option_to_believe_the_claimed_time_is_strict(dev, retired_at, accepted):
    store = dev.store(status="retired", retired_at=retired_at)
    verdict = dev.trusted(dev.env, store, historical_acceptance="signer-asserted")
    assert verdict.trusted is accepted
    assert verdict.reasons == (
        ("CHRONOLOGY_UNAUTHENTICATED",) if accepted else ("SIGNED_AFTER_RETIREMENT",)
    )


def test_a_token_from_the_future_does_not_count(world):
    env, verifier = _stamp(world, world.env, NOW + timedelta(minutes=6))
    world.refuses(env, "TIMESTAMP_FAILED", timestamp_verifier=verifier)


def test_a_token_taken_from_another_statement_is_refused(world):
    other, verifier = _stamp(world, world.statement(), ISSUED)
    moved = dataclasses.replace(world.env, timestamps=other.timestamps)
    world.refuses(moved, "TIMESTAMP_FAILED", timestamp_verifier=verifier)


def test_the_claimed_time_must_be_inside_the_window(world):
    late = NOW + timedelta(minutes=5, seconds=1)
    assert world.refusal(world.statement(issued_at=late)) == ("REPORT_FROM_FUTURE",)
    early = NOW - timedelta(days=30, seconds=1)
    assert world.refusal(world.statement(issued_at=early)) == ("REPORT_TOO_OLD",)
    assert world.trusted(world.statement(issued_at=NOW - timedelta(days=30))).trusted


@pytest.mark.parametrize("audience", [["other"], ["Buyer"], ["buyer "], ["b\u0443uyer", "buy"]])
def test_a_statement_for_another_verifier_is_refused(world, audience):
    world.refuses(world.resigned(_set(audience=audience)), "AUDIENCE_MISMATCH")


def test_an_addressed_statement_needs_a_verifier_id_outside_development(world):
    if world.profile == "high-assurance":
        document = world.resigned(lambda s: s["predicate"].pop("audience"))
        world.refuses(document, "AUDIENCE_MISMATCH")
        return
    verdict = world.trusted(world.env, verifier_id=None)
    assert verdict.trusted is (world.profile == "development")


# --- replay ---------------------------------------------------------------------------------------


def _v1(world: World, run_id: str) -> Any:
    return ai_run_envelope(
        signer=world.signer,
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
        audit_run_id=run_id,
        audience=["buyer"],
        issued_at=ISSUED,
    )


@pytest.mark.parametrize("mode", ["check", "record"])
@pytest.mark.parametrize("order", ["v1 then v2", "v2 then v1", "v2 then v2"])
def test_a_run_id_is_accepted_once_across_both_formats(world, order, mode):
    reports = {
        "v1 then v2": (_v1(world, world.run_id), world.env),
        "v2 then v1": (world.env, _v1(world, world.run_id)),
        "v2 then v2": (world.env, world.statement(value=0.99, audit_run_id=world.run_id)),
    }
    first, second = reports[order]
    assert world.decide(first).accepted
    decision = world.decide(second, replay_mode=mode)
    assert not decision.accepted and decision.verification is not None
    assert decision.verification.reasons == ("REPLAY_DETECTED",)


@pytest.mark.parametrize(
    "respell",
    [
        str.upper,
        lambda u: u.replace("-", ""),
        lambda u: "{" + u + "}",
        lambda u: "urn:uuid:" + u,
        lambda u: u + "\n",
        lambda u: " " + u,
        lambda u: chr(0xFF10) + u[1:],
    ],
    ids=["upper", "no hyphens", "braces", "urn", "newline", "space", "full-width digit"],
)
def test_a_run_id_cannot_be_respelled_to_look_new(world, respell):
    fixed = "0f1c2a7e-3b4d-4e8f-9a0b-1c2d3e4f5a6b"
    assert world.trusted(world.statement(audit_run_id=fixed)).trusted
    world.refuses(world.resigned(_set(auditRunId=respell(fixed))), *MALFORMED)


def test_simultaneous_presentations_are_accepted_once(world):
    start = threading.Barrier(8)
    results: list[bool] = []

    def present() -> None:
        start.wait()
        results.append(world.decide(world.env.to_json()).accepted)

    threads = [threading.Thread(target=present) for _ in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(results) == [False] * 7 + [True]


def test_a_replay_store_that_fails_is_not_read_as_no_replay(world, monkeypatch):
    def broken(*args: Any, **kwargs: Any) -> bool:
        raise OSError("disk")

    monkeypatch.setattr(world.cache, "record", broken)
    verdict = world.trusted(world.env)
    if (
        world.profile == "development"
    ):  # documented: a note in this profile, a refusal in the others
        assert verdict.trusted and "REPLAY_STATE_UNAVAILABLE" in verdict.reasons
    else:
        assert not verdict.trusted and verdict.reasons == ("REPLAY_STATE_UNAVAILABLE",)


def test_a_statement_older_than_a_migrated_replay_store_is_refused(world, monkeypatch):
    monkeypatch.setattr(world.cache, "history_cutover", lambda: ISSUED)
    assert world.refusal(world.env) == ("REPLAY_HISTORY_UNKNOWN",)
    assert world.trusted(world.statement(issued_at=ISSUED + timedelta(minutes=6))).trusted


# --- objects that answer for themselves -------------------------------------------------------------


class _Text(str):
    """Equal to everything, so a comparison made with it always succeeds."""

    __hash__ = str.__hash__

    def __eq__(self, other: object) -> bool:
        return True

    def __ne__(self, other: object) -> bool:
        return False


class _Dict(dict[str, Any]):
    pass


STAMP = {"issuer": "t", "tokenB64": "AAAA", "issuedAt": "2026-12-01T12:00:00Z"}


def test_str_and_dict_subclasses_are_refused(world):
    def variants() -> Any:
        for name in ("payloadType", "payload"):
            document = world.env.to_dict()
            document[name] = _Text(document[name])
            yield document
        document = world.env.to_dict()
        document["signatures"][0]["sig"] = _Text(document["signatures"][0]["sig"])
        yield document
        document = world.env.to_dict()
        document["signatures"][0] = _Dict(document["signatures"][0])
        yield document
        yield _Dict(world.env.to_dict())
        document = world.env.to_dict()
        document[_Text("extra")] = 1
        yield document

    for document in variants():
        assert world.refusal(document) == MALFORMED
        assert world.decide(document).reasons == ("NOT_TRUSTED",)
    assert world.decide(world.env).accepted


def test_the_engine_refuses_a_subclass_or_an_object_with_something_added(world):
    class Own(AiRunStatementV2):
        def pae(self) -> bytes:  # pragma: no cover - must never be called
            raise AssertionError("the verifier asked the object")

    def shadowed(name: str, value: Any) -> AiRunStatementV2:
        env = dataclasses.replace(world.env)
        object.__setattr__(env, name, value)
        return env

    class Payload(bytes):
        pass

    for bad in (
        Own(world.env.payload, world.env.signature),
        shadowed("pae", lambda: b""),
        shadowed("statement", dict),
        shadowed("note", 1),
        dataclasses.replace(world.env, payload=Payload(world.env.payload)),
        dataclasses.replace(world.env, signature=Payload(world.env.signature)),
        dataclasses.replace(world.env, payload_type=_Text("text/plain")),
        dataclasses.replace(world.env, keyid=_Text("lab-1")),
        dataclasses.replace(world.env, timestamps=[STAMP]),
        dataclasses.replace(world.env, timestamps=(_Dict(STAMP),)),
    ):
        result = verify(bad, world.policy())
        assert result.blocking_reasons == ("MALFORMED_ENVELOPE",) and not result.accepted
    assert verify(world.env, world.policy()).accepted


def test_an_object_whose_fields_change_between_reads_is_judged_on_one_reading(world):
    """The first reading is a statement below the buyer's threshold. A later one would pass."""
    low, high = world.statement(value=0.5), world.statement(value=0.99)
    reads: list[str] = []

    class Shifting(AiRunStatementV2):
        def __getattribute__(self, name: str) -> Any:
            if name in ("payload", "signature"):
                reads.append(name)
                return getattr(low if reads.count(name) == 1 else high, name)
            return super().__getattribute__(name)

    shifting = Shifting(low.payload, low.signature)
    reads.clear()
    assert world.decide(shifting).reasons == ("RULE_0_THRESHOLD_NOT_MET",)
    assert sorted(reads) == ["payload", "signature"]


def test_bytes_that_change_between_reads_are_judged_on_one_reading(world):
    """``bytes()`` of a subclass runs its own code, which may answer differently each time."""
    texts = [world.statement(value=v).to_json().encode() for v in (0.5, 0.99)]
    for start in (0, 1):
        reads = [start]

        class Shifting(bytes):
            def __bytes__(self, reads: list[int] = reads) -> bytes:
                reads[0] += 1
                return texts[reads[0] % 2]

        decision = world.decide(Shifting(texts[0]), replay_mode="check")
        judged = decision.verification
        assert judged is not None and judged.result is not None
        run_ids = [json.loads(parse_ai_run_v2(t).payload)["predicate"]["auditRunId"] for t in texts]
        # Accepted only if the statement that was verified is the one above the threshold.
        assert decision.accepted is (judged.result.audit_run_id == run_ids[1])


# --- the buyer's policy -------------------------------------------------------------------------------


@pytest.mark.parametrize("metric", ["\u0430ccuracy", "accuracy ", "Accuracy", "accuracy\u200b"])
def test_a_metric_that_only_looks_like_the_required_one_does_not_count(world, metric):
    document = world.resigned(lambda s: s["predicate"]["claims"][0].update(metric=metric))
    assert world.decide(document).reasons == ("RULE_0_CLAIM_MISSING",)


def test_a_worse_value_for_the_same_dataset_digest_is_not_hidden_by_a_second_name(world):
    def change(statement: dict[str, Any]) -> None:
        predicate = statement["predicate"]
        predicate["inputs"].append(
            {
                "role": "evaluation_dataset",
                "resource": {"name": "again", "digest": {"sha256": "b" * 64}},
            }
        )
        predicate["claims"].append({**predicate["claims"][0], "dataset": "again", "value": 0.1})

    assert world.decide(world.resigned(change)).reasons == ("RULE_0_THRESHOLD_NOT_MET",)


@pytest.mark.parametrize(
    ("top", "rule", "days", "code"),
    [
        ({}, {}, 0, None),
        ({"allowed_issuers": ["other-lab"]}, {}, 0, "ISSUER_NOT_ALLOWED"),
        ({"allowed_key_ids": ["lab-2"]}, {}, 0, "KEY_NOT_ALLOWED"),
        ({"max_age_days": 1}, {}, 1, "TOO_OLD"),
        ({}, {}, -2, "FUTURE_DATED"),
        ({"subject_sha256": "f" * 64}, {}, 0, "SUBJECT_MISMATCH"),
        ({}, {"dataset_sha256": "f" * 64}, 0, "RULE_0_CLAIM_MISSING"),
        ({}, {"unit": "percent"}, 0, "RULE_0_UNIT_MISMATCH"),
    ],
)
def test_every_check_of_the_buyer_policy_applies(world, top, rule, days, code):
    base = {
        "kind": "evaluation_metric",
        "metric": "accuracy",
        "comparison": ">=",
        "threshold": 0.9,
    }
    policy = parse_policy({"policy_version": 1, "require": [{**base, **rule}], **top})
    store = world.store()
    decision = evaluate_evidence(
        world.env,
        store,
        policy,
        verification_policy=world.policy(store),
        now=NOW + timedelta(days=days),
    )
    assert decision.accepted is (code is None)
    assert decision.reasons == (() if code is None else (code,))
    # A statement this policy rejected can be presented to another one.
    assert world.decide(world.env).accepted is (code is not None)


# --- the closed vocabulary and its limits --------------------------------------------------------------


def _paths(value: Any, path: tuple[Any, ...] = ()) -> Any:
    if isinstance(value, dict):
        yield path
        for key, item in value.items():
            yield from _paths(item, (*path, key))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from _paths(item, (*path, index))


def _at(value: Any, path: tuple[Any, ...]) -> Any:
    for key in path:
        value = value[key]
    return value


def _full(statement: dict[str, Any]) -> None:
    """Add every optional field, so that every object of the format is present."""
    predicate = statement["predicate"]
    predicate["runtime"] = {
        "packages": [{"name": "p", "version": "1"}],
        "properties": {"os": "linux"},
    }
    predicate["inputs"].append(
        {
            "role": "code",
            "resource": {
                "name": "e.py",
                "digest": {"gitCommit": "c" * 40, "sha256": "d" * 64},
                "uri": "u",
            },
            "version": "v",
        }
    )
    predicate["claims"][0].update(
        sampleSize=10, interval={"lower": 0.9, "upper": 0.95, "level": 0.95, "method": "m"}
    )


def test_an_unknown_field_is_refused_in_every_object(dev):
    template = json.loads(dev.env.payload)
    _full(template)
    paths = [p for p in _paths(template) if p[-1:] != ("properties",)]
    assert len(paths) == 14
    for path in paths:

        def change(statement: dict[str, Any], path: tuple[Any, ...] = path) -> None:
            _full(statement)
            _at(statement, path)["x"] = "y"

        with pytest.raises(EnvelopeFormatError):
            parse_ai_run_v2(dev.resigned(change))
    assert dev.trusted(dev.resigned(_full)).trusted


OPTIONAL_FIELDS = {
    ("predicate", *rest)
    for rest in (
        ("audience",),
        ("runtime",),
        ("runtime", "packages"),
        ("runtime", "properties"),
        ("runtime", "properties", "os"),
        ("inputs", 1, "version"),
        ("inputs", 1, "resource", "uri"),
        ("inputs", 1, "resource", "digest", "sha256"),
        ("inputs", 1, "resource", "digest", "gitCommit"),
        ("claims", 0, "dataset"),
        ("claims", 0, "sampleSize"),
        ("claims", 0, "interval"),
    )
}


def test_every_required_field_is_required(dev):
    template = json.loads(dev.env.payload)
    _full(template)
    checked = 0
    for path in _paths(template):
        for key in _at(template, path):
            if (*path, key) in OPTIONAL_FIELDS:
                continue

            def change(
                statement: dict[str, Any], path: tuple[Any, ...] = path, key: str = key
            ) -> None:
                _full(statement)
                del _at(statement, path)[key]

            with pytest.raises(EnvelopeFormatError):
                parse_ai_run_v2(dev.resigned(change))
            checked += 1
    assert checked == 37


P = ("predicate",)
CLAIM = (*P, "claims", 0)
CODE = (*P, "inputs", 1)
STRING_LIMITS = [
    (("subject", 0, "name"), 128),
    ((*P, "issuer"), 256),
    ((*P, "keyId"), 256),
    ((*P, "deploymentId"), 256),
    ((*P, "audience", 0), 256),
    ((*CODE, "resource", "name"), 128),
    ((*CODE, "resource", "uri"), 1000),
    ((*CODE, "version"), 128),
    ((*P, "runtime", "packages", 0, "name"), 128),
    ((*P, "runtime", "packages", 0, "version"), 128),
    ((*P, "runtime", "properties", "os"), 128),
    ((*CLAIM, "metric"), 128),
    ((*CLAIM, "unit"), 128),
    ((*CLAIM, "method"), 1000),
    ((*CLAIM, "interval", "method"), 1000),
]


@pytest.mark.parametrize(
    ("path", "limit"), STRING_LIMITS, ids=[".".join(map(str, p)) for p, _ in STRING_LIMITS]
)
def test_string_limits_are_counted_in_code_points(dev, path, limit):
    def with_value(value: Any) -> dict[str, Any]:
        def change(statement: dict[str, Any]) -> None:
            _full(statement)
            _at(statement, path[:-1])[path[-1]] = value

        return dev.resigned(change)

    parse_ai_run_v2(with_value(ASTRAL * limit))
    parse_ai_run_v2(with_value("x"))
    for bad in (ASTRAL * (limit + 1), "", None, 1, ["x"]):
        with pytest.raises(EnvelopeFormatError):
            parse_ai_run_v2(with_value(bad))


LIST_LIMITS: dict[str, tuple[int, int, Callable[[dict[str, Any], int], None]]] = {
    "subject": (1, 1, lambda s, n: s.update(subject=s["subject"] * n)),
    "audience": (1, 64, lambda s, n: _set(audience=[f"v{i}" for i in range(n)])(s)),
    "claims": (
        1,
        64,
        lambda s, n: _set(
            claims=[{**s["predicate"]["claims"][0], "metric": f"m{i}"} for i in range(n)]
        )(s),
    ),
    "inputs": (
        0,
        64,
        lambda s, n: (
            s["predicate"]["claims"][0].pop("dataset", None),
            _set(
                inputs=[
                    {
                        "role": "inference_input",
                        "resource": {"name": f"i{i}", "digest": {"sha256": "e" * 64}},
                    }
                    for i in range(n)
                ]
            )(s),
        )[1],
    ),
    "packages": (
        1,
        64,
        lambda s, n: _set(
            runtime={"packages": [{"name": f"p{i}", "version": "1"} for i in range(n)]}
        )(s),
    ),
    "properties": (
        1,
        32,
        lambda s, n: _set(runtime={"properties": {f"k{i}": "v" for i in range(n)}})(s),
    ),
}


@pytest.mark.parametrize("name", sorted(LIST_LIMITS))
def test_list_limits_hold_at_both_ends(dev, name):
    low, high, build = LIST_LIMITS[name]
    for count in (low, high):
        parse_ai_run_v2(dev.resigned(lambda s, c=count: build(s, c)))
    for count in {high + 1, low - 1} - {-1}:
        with pytest.raises(EnvelopeFormatError):
            parse_ai_run_v2(dev.resigned(lambda s, c=count: build(s, c)))


def _claim(**fields: Any) -> Callable[[dict[str, Any]], None]:
    return lambda s: s["predicate"]["claims"][0].update(fields)


def _interval(**fields: Any) -> Callable[[dict[str, Any]], None]:
    interval = {"lower": 0.9, "upper": 0.95, "level": 0.95, "method": "m", **fields}
    return _claim(interval=interval)


@pytest.mark.parametrize(
    ("change", "accepted"),
    [
        (_claim(value=2**53 - 1), True),
        (_claim(value=-(2**53 - 1)), True),
        (_claim(value=-(2**53)), False),
        (_claim(value=None), False),
        (_claim(sampleSize=1), True),
        (_claim(sampleSize=2**53 - 1), True),
        (_claim(sampleSize=2**53), False),
        (_claim(sampleSize=1.0), False),
        (_claim(sampleSize=True), False),
        (_set(trustPolicyVersion=0), True),
        (_set(trustPolicyVersion=2**53), False),
        (_set(trustPolicyVersion=1.0), False),
        (_interval(lower=0.95), True),
        (_interval(lower=0.9500001), False),
        (_interval(level=1.0), False),
        (_interval(level=0.0), False),
        (_interval(level=True), False),
        (_interval(upper=2**53), False),
        (_claim(dataset="nowhere"), False),
        (_claim(dataset=None), False),
        (_set(issuedAt="2026-12-01T12:00:00.123456Z"), True),
        (_set(issuedAt="2026-12-01t12:00:00Z"), False),
        (_set(issuedAt="2026-12-01T12:00:00-00:00"), False),
        (_set(issuedAt="2026-12-01 12:00:00Z"), False),
        (_set(issuedAt="2026-02-30T12:00:00Z"), False),
        (_set(issuedAt="2026-12-01T12:00:60Z"), False),
        (_set(issuedAt="\u0662\u0660\u0662\u0666-12-01T12:00:00Z"), False),
    ],
)
def test_numbers_and_times_at_their_edges(dev, change, accepted):
    document = dev.resigned(change)
    if accepted:
        assert dev.trusted(document).trusted
        return
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)


@pytest.mark.parametrize("digest", ["A" * 64, "a" * 63, "a" * 65, "\uff41" * 64, " " + "a" * 63])
def test_a_digest_is_64_lowercase_hex_everywhere(dev, digest):
    def subject(statement: dict[str, Any]) -> None:
        statement["subject"][0]["digest"]["sha256"] = digest

    def dataset(statement: dict[str, Any]) -> None:
        statement["predicate"]["inputs"][0]["resource"]["digest"]["sha256"] = digest

    for change in (subject, dataset, _set(publicKeyFingerprint=digest)):
        with pytest.raises(EnvelopeFormatError):
            parse_ai_run_v2(dev.resigned(change))


@pytest.mark.parametrize(
    "role", ["evaluation_dataset", "inference_input", "configuration", "Code", "", None]
)
def test_only_code_may_be_named_by_a_git_commit(dev, role):
    def change(statement: dict[str, Any]) -> None:
        statement["predicate"]["inputs"].append(
            {"role": role, "resource": {"name": "n", "digest": {"gitCommit": "a" * 40}}}
        )

    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(dev.resigned(change))


@pytest.mark.parametrize(
    ("entry", "accepted"),
    [
        ({"role": "configuration", "resource": {"digest": {"sha256": "c" * 64}}}, True),
        ({"role": "code", "resource": {"digest": {"gitCommit": "c" * 64}}}, True),
        ({"role": "code", "resource": {"digest": {}}}, False),
        ({"role": "code", "resource": {"digest": {"gitCommit": "c" * 41}}}, False),
        ({"role": "code", "resource": {"digest": {"gitCommit": "C" * 40}}}, False),
        ({"role": "training_dataset", "resource": {"digest": {"sha256": "c" * 64}}}, False),
        ({"role": "Configuration", "resource": {"digest": {"sha256": "c" * 64}}}, False),
        ({"role": ["code"], "resource": {"digest": {"sha256": "c" * 64}}}, False),
    ],
)
def test_the_role_and_digest_of_an_added_input_are_checked(dev, entry, accepted):
    """The rest of the statement stays valid, so nothing else can be the cause of a refusal."""

    def change(statement: dict[str, Any]) -> None:
        resource = {"name": "added", **entry["resource"]}
        statement["predicate"]["inputs"].append({**entry, "resource": resource})

    document = dev.resigned(change)
    if accepted:
        assert dev.trusted(document).trusted
        return
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)


def test_a_package_is_listed_once(dev):
    package = {"name": "numpy", "version": "1"}
    other = {"name": "scipy", "version": "1"}
    parse_ai_run_v2(dev.resigned(_set(runtime={"packages": [package, other]})))
    with pytest.raises(EnvelopeFormatError):
        packages = [package, {**package, "version": "2"}]
        parse_ai_run_v2(dev.resigned(_set(runtime={"packages": packages})))


def test_a_claim_without_a_dataset_counts_as_one_dataset(dev):
    def twice(statement: dict[str, Any]) -> None:
        claim = dict(statement["predicate"]["claims"][0])
        del claim["dataset"]
        statement["predicate"]["claims"] += [claim, {**claim, "value": 0.1}]

    def once(statement: dict[str, Any]) -> None:
        twice(statement)
        statement["predicate"]["claims"].pop()

    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(dev.resigned(twice))
    parse_ai_run_v2(dev.resigned(once))


@pytest.mark.parametrize(
    ("fields", "accepted"),
    [
        ({}, True),
        ({"issuer": "t" * 256}, True),
        ({"issuer": "t" * 257}, False),
        ({"issuer": ""}, False),
        ({"tokenB64": "AA"}, False),
        ({"tokenB64": "AB=="}, False),
        ({"tokenB64": "AAAA\n"}, False),
        ({"tokenB64": ""}, False),
        ({"tokenB64": None}, False),
        ({"issuedAt": "yesterday"}, False),
        ({"note": "x"}, False),
    ],
)
def test_timestamp_entries_are_checked_when_parsed_and_when_verified(dev, fields, accepted):
    entry = {**STAMP, **fields}
    document = {**dev.env.to_dict(), "regauditTimestamps": [entry]}
    built = dataclasses.replace(dev.env, timestamps=(entry,))
    if accepted:
        assert dev.trusted(document).trusted
        return
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2(document)
    assert verify(built, dev.policy()).blocking_reasons == ("MALFORMED_ENVELOPE",)


def test_the_number_of_timestamps_is_limited_when_parsed_and_when_verified(dev):
    entry = dict(STAMP)
    built = dataclasses.replace(dev.env, timestamps=(entry,) * 9)
    assert verify(built, dev.policy()).blocking_reasons == ("MALFORMED_ENVELOPE",)
    eight = {**dev.env.to_dict(), "regauditTimestamps": [entry] * 8}
    assert dev.trusted(eight).trusted
    with pytest.raises(EnvelopeFormatError):
        parse_ai_run_v2({**eight, "regauditTimestamps": [entry] * 9})


# --- what an error says ---------------------------------------------------------------------------------

HOSTILE = "\x1b[2J\x1b]0;owned\x07\r\nTRUSTED\u202e\x9b31m\u2028"
# Control characters except the newline, line separators, and the marks that change the text direction.
_UNSAFE = frozenset(
    map(
        chr,
        [
            *range(0x0A),
            *range(0x0B, 0x20),
            *range(0x7F, 0xA0),
            *range(0x2028, 0x202F),
            *range(0x2066, 0x206A),
        ],
    )
)


def _hostile_documents(world: World) -> dict[str, str]:
    def in_payload(change: Callable[[dict[str, Any]], Any]) -> str:
        return json.dumps(world.resigned(change))

    text = world.env.to_json(indent=None)
    key = json.dumps(HOSTILE)
    return {
        "duplicate envelope key": text[:-1] + f", {key}: 1, {key}: 2}}",
        "payload type": json.dumps({**world.env.to_dict(), "payloadType": HOSTILE}),
        "unknown predicate field": in_payload(_set(**{HOSTILE: 1})),
        "unknown digest": in_payload(lambda s: s["subject"][0]["digest"].update({HOSTILE: "x"})),
        "issue time": in_payload(_set(issuedAt=HOSTILE)),
        "run id": in_payload(_set(auditRunId=HOSTILE)),
        "role": in_payload(lambda s: s["predicate"]["inputs"][0].update(role=HOSTILE)),
        "claim dataset": in_payload(_claim(dataset=HOSTILE)),
        "duplicate input": in_payload(
            lambda s: s["predicate"]["inputs"].extend(
                [{"role": "code", "resource": {"name": HOSTILE, "digest": {"sha256": "a" * 64}}}]
                * 2
            )
        ),
        "duplicate metric": in_payload(
            lambda s: s["predicate"].update(
                claims=[{**s["predicate"]["claims"][0], "metric": HOSTILE}] * 2
            )
        ),
        "issuer": in_payload(_set(issuer=HOSTILE)),
        "key id": in_payload(_set(keyId=HOSTILE)),
        "deployment": in_payload(_set(deploymentId=HOSTILE)),
        "timestamp": json.dumps(
            {
                **world.env.to_dict(),
                "regauditTimestamps": [{"issuer": "t", "tokenB64": "AAAA", "issuedAt": HOSTILE}],
            }
        ),
    }


HOSTILE_NAMES = (
    "claim dataset", "deployment", "duplicate envelope key", "duplicate input", "duplicate metric", "issue time",
    "issuer", "key id", "payload type", "role", "run id", "timestamp", "unknown digest", "unknown predicate field",
)  # fmt: skip


@pytest.mark.parametrize("name", HOSTILE_NAMES)
def test_untrusted_text_is_escaped_in_errors_and_on_the_terminal(dev, capsys, name):
    documents = _hostile_documents(dev)
    assert sorted(documents) == sorted(HOSTILE_NAMES)
    text = documents[name]
    verdict = dev.trusted(text)
    assert not verdict.trusted
    assert _UNSAFE.isdisjoint(verdict.detail) and "\n" not in verdict.detail

    def write(filename: str, content: str) -> str:
        (dev.folder / filename).write_text(content, encoding="utf-8")
        return str(dev.folder / filename)

    report = write("report.json", text)
    pem = dev.signer.public_key_pem()
    entry = {"issuer": "eval-lab", "public_key_pem": pem, "status": "active"}
    store = write(
        "store.json", json.dumps({"entries": {"lab-1": {**entry, "primitives": ["ai_run"]}}})
    )
    rule = {
        "kind": "evaluation_metric",
        "metric": "accuracy",
        "comparison": ">=",
        "threshold": 0.9,
    }
    policy = write("policy.json", json.dumps({"policy_version": 1, "require": [rule]}))
    for argv in (
        ["verify", "-i", report, "--trusted-keys", store],
        ["verify", "-i", report, "--trusted-keys", store, "--response-format", "v2"],
        ["evaluate", "-i", report, "--trusted-keys", store, "--policy", policy],
    ):
        code = main(argv)
        out, err = capsys.readouterr()
        # This store entry does not restrict deployments, so any deployment name is accepted, and shown.
        assert (code == 0) is (name == "deployment")
        assert _UNSAFE.isdisjoint(out + err)
        assert not any(line.startswith("TRUSTED") for line in (out + err).splitlines())


def test_errors_do_not_repeat_the_signature_or_field_values(dev):
    """A refused report may hold something private. The message names the field, not what is in it."""
    marker = "s3cret-marker-0123456789"
    changes: list[Callable[[dict[str, Any]], Any]] = [
        _set(statement=marker),
        _set(publicKeyFingerprint=marker),
        _set(auditRunId=marker),
        _set(trustPolicyVersion=marker),
        _set(inputs=marker),
        _claim(value=marker),
        _claim(kind=marker),
        _claim(method=marker * 100),
        lambda s: s["subject"][0]["digest"].update(sha256=marker),
        _set(note=marker),
    ]
    for change in changes:
        verdict = dev.trusted(dev.resigned(change))
        assert verdict.reasons == MALFORMED and marker not in verdict.detail
    document = dev.env.to_dict()
    document["signatures"][0]["sig"] = marker
    verdict = dev.trusted(document)
    assert verdict.reasons == MALFORMED and marker not in verdict.detail


def test_a_private_key_given_as_any_file_is_not_shown(dev, capsys):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

    pem = (
        Ed25519PrivateKey.generate()
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode()
    )
    secret = pem.splitlines()[1]
    good = dev.folder / "report.json"
    good.write_text(dev.env.to_json())
    pem_file = dev.folder / "k.pem"
    pem_file.write_text(pem)
    json_file = dev.folder / "k.json"
    json_file.write_text(json.dumps({"private_key": pem}))
    store_file = dev.folder / "k-store.json"
    store_file.write_text(
        json.dumps(
            {"entries": {"lab-1": {"issuer": "x", "public_key_pem": pem, "status": "active"}}}
        )
    )
    for bad in map(str, (pem_file, json_file, store_file)):
        for argv in (
            ["verify", "-i", bad, "--trusted-keys", bad],
            ["verify", "-i", str(good), "--trusted-keys", bad],
            ["evaluate", "-i", str(good), "--trusted-keys", bad, "--policy", bad],
            ["evaluate", "-i", bad, "--trusted-keys", bad, "--policy", bad],
        ):
            assert main(argv) in (2, 3)
            out, err = capsys.readouterr()
            assert out == "" and err != "" and secret not in err


def test_damaged_envelope_text_gives_a_documented_error_or_changes_nothing_signed(dev):
    text = dev.env.to_json(indent=None).encode()
    parsed = 0
    for cut in range(0, len(text), 5):
        for data in (text[:cut], text[:cut] + b"\xff" + text[cut:], text[:cut] + text[cut + 1 :]):
            try:
                env = parse_ai_run_v2(data)
            except (EnvelopeFormatError, CanonicalError):
                continue
            parsed += 1  # for example a byte removed from the key id hint
            same = (env.payload, env.signature) == (dev.env.payload, dev.env.signature)
            assert dev.trusted(env, replay_mode="off").trusted is same
    assert parsed
