"""Inputs that must be refused plainly: contradicting units, 24:00:00, unreadable objects, huge names, shared lists.

Each case is run for the report formats it applies to. Synthetic keys and values only.
"""

from __future__ import annotations

import base64
import collections
import dataclasses
import itertools
import json
import threading
import time
import types
from collections.abc import Iterator, Mapping
from datetime import datetime, timedelta, timezone
from typing import Any

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe import _time as rfc3339
from regaudit_fhe import report_v2
from regaudit_fhe._messages import MAX_MESSAGE, shorten
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.ai_run_v2 import AiRunStatementV2, ai_run_statement_v2, parse_ai_run_v2
from regaudit_fhe.canonical import MAX_INPUT_BYTES, CanonicalError, loads_strict
from regaudit_fhe.evidence_policy import PolicyFormatError, evaluate_evidence, parse_policy
from regaudit_fhe.replay import SqliteReplayCache
from regaudit_fhe.report_v2 import (
    AuditEnvelopeV2,
    EnvelopeFormatError,
    _measure_plain_json,
    _measure_size,
    assert_object_size,
    parse_envelope_strict,
)
from regaudit_fhe.reports import AuditEnvelope, canonical_json, envelope, sha256_hex
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.trusted import verify_trusted
from regaudit_fhe.verification import VerificationPolicy, verify

ISSUED = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
NOW = ISSUED + timedelta(days=1)
MODEL, DATA, OTHER = "a" * 64, "b" * 64, "c" * 64
FORMATS = ("v1", "v2")


@pytest.fixture(scope="module")
def signer() -> rf.Signer:
    return rf.Signer.generate(issuer="eval-lab", key_id="lab-1")


@pytest.fixture(scope="module")
def store(signer: rf.Signer) -> TrustStore:
    entry = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["ai_run"],
    }
    return TrustStore.from_dict({"entries": {signer.key_id: entry}})


def _claim(
    value: float, unit: str, dataset: str | None, metric: str = "accuracy"
) -> dict[str, Any]:
    claim = {
        "kind": "evaluation_metric",
        "metric": metric,
        "value": value,
        "unit": unit,
        "method": "top-1, one run",
    }
    return claim if dataset is None else {**claim, "dataset": dataset}


def _report(
    fmt: str, signer: rf.Signer, claims: list[dict[str, Any]], inputs: dict[str, str]
) -> AuditEnvelopeV2 | AiRunStatementV2:
    common: dict[str, Any] = {
        "signer": signer,
        "deployment_id": "lab-prod",
        "issued_at": ISSUED,
        "claims": claims,
    }
    if fmt == "v1":
        return ai_run_envelope(
            subject={"name": "model-x", "sha256": MODEL},
            inputs=[
                {"role": "evaluation_dataset", "name": n, "sha256": d} for n, d in inputs.items()
            ],
            **common,
        )
    return ai_run_statement_v2(
        subject={"name": "model-x", "digest": {"sha256": MODEL}},
        inputs=[
            {"role": "evaluation_dataset", "resource": {"name": n, "digest": {"sha256": d}}}
            for n, d in inputs.items()
        ],
        **common,
    )


def _good(fmt: str, signer: rf.Signer) -> AuditEnvelopeV2 | AiRunStatementV2:
    return _report(fmt, signer, [_claim(0.93, "fraction", "holdout")], {"holdout": DATA})


def _decide(report: Any, store: TrustStore, **rule: Any) -> tuple[str, ...]:
    base = {
        "kind": "evaluation_metric",
        "metric": "accuracy",
        "comparison": ">=",
        "threshold": 0.9,
    }
    policy = parse_policy({"policy_version": 1, "require": [{**base, **rule}]})
    decision = evaluate_evidence(report, store, policy, now=NOW)
    assert decision.accepted is (decision.reasons == ())
    return decision.reasons


# --- a rule's unit --------------------------------------------------------------------------------------


@pytest.mark.parametrize("fmt", FORMATS)
def test_a_claim_in_another_unit_on_the_same_data_is_not_ignored(fmt, signer, store):
    """One file listed under two names, with 0.93 fraction for one and 10 percent for the other."""
    claims = [_claim(0.93, "fraction", "holdout"), _claim(10, "percent", "again")]
    for ordered in (claims, claims[::-1]):
        report = _report(fmt, signer, ordered, {"holdout": DATA, "again": DATA})
        reasons = _decide(report, store, unit="fraction", dataset_sha256=DATA)
        assert reasons == ("RULE_0_UNIT_MISMATCH",)
        assert _decide(report, store, unit="fraction") == ("RULE_0_UNIT_MISMATCH",)


@pytest.mark.parametrize("fmt", FORMATS)
def test_only_claims_the_rule_is_about_must_use_its_unit(fmt, signer, store):
    """Another dataset (when the rule names one) and another metric may use any unit."""
    claims = [
        _claim(0.93, "fraction", "holdout"),
        _claim(10, "percent", "elsewhere"),
        _claim(12, "ms", "holdout", metric="latency"),
    ]
    report = _report(fmt, signer, claims, {"holdout": DATA, "elsewhere": OTHER})
    assert _decide(report, store, unit="fraction", dataset_sha256=DATA) == ()
    assert _decide(report, store, unit="fraction") == ("RULE_0_UNIT_MISMATCH",)


# --- 24:00:00 -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("rest", ["Z", "z", "+00:00", "+14:00", ".0Z", ".000000Z"])
def test_hour_24_is_refused_on_every_python_version(rest):
    """Python 3.14 reads it as midnight of the next day; earlier versions refuse it."""
    with pytest.raises(ValueError, match="not an RFC 3339 timestamp"):
        rfc3339.parse_rfc3339("2026-12-01T24:00:00" + rest)
    assert rfc3339.parse_rfc3339("2026-12-01T23:59:59" + rest).hour == 23


@pytest.mark.parametrize("sign", "+-")
@pytest.mark.parametrize("offset", ["00:60", "00:99", "05:60", "14:75", "23:60", "24:00", "99:00"])
def test_an_impossible_utc_offset_is_refused(offset, sign, signer, store):
    """Python reads +00:99 as one hour and 39 minutes. No clock has an offset with more than 59 minutes."""
    text = f"2026-12-01T12:00:00{sign}{offset}"
    with pytest.raises(ValueError, match="not an RFC 3339 timestamp"):
        rfc3339.parse_rfc3339(text)
    document = {**_good("v1", signer).to_dict(), "issued_at": text}
    assert verify_trusted(document, store).reasons == ("MALFORMED_REPORT",)


@pytest.mark.parametrize("offset", ["+00:00", "-00:00", "+05:45", "-03:30", "+14:00", "+23:59"])
def test_a_possible_utc_offset_is_still_read(offset):
    text = "2026-12-01T12:00:00" + offset
    assert rfc3339.parse_rfc3339(text) == datetime.fromisoformat(text)


def test_hour_24_never_reaches_the_standard_library(monkeypatch):
    """The refusal must not depend on what this Python version's parser accepts."""

    class Lenient(datetime):
        @classmethod
        def fromisoformat(cls, text: str) -> datetime:  # type: ignore[override]
            return ISSUED

    monkeypatch.setattr(rfc3339, "datetime", Lenient)
    assert rfc3339.parse_rfc3339("2026-12-01T00:00:00Z") == ISSUED
    with pytest.raises(ValueError):
        rfc3339.parse_rfc3339("2026-12-01T24:00:00Z")


# --- objects that cannot be read ------------------------------------------------------------------------


BUYER = parse_policy(
    {
        "policy_version": 1,
        "require": [
            {"kind": "evaluation_metric", "metric": "accuracy", "comparison": ">=", "threshold": 0}
        ],
    }
)


@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2, AiRunStatementV2])
@pytest.mark.parametrize("profile", ["development", "confidential", "high-assurance", "secure-v1"])
def test_an_object_without_its_fields_is_refused_not_raised(cls, profile, store, tmp_path):
    bare = object.__new__(cls)
    policy = VerificationPolicy(
        profile=profile,
        trust_store=store,
        verifier_id="buyer",
        max_age=timedelta(days=30),
        replay_cache=SqliteReplayCache(tmp_path / "replay.sqlite"),
        replay_mode="check",
        now=lambda: NOW,
    )
    verdict = verify_trusted(bare, store, policy=policy)
    assert not verdict.trusted and verdict.reasons == ("MALFORMED_REPORT",)
    assert verify(bare, policy).blocking_reasons == ("MALFORMED_ENVELOPE",)
    decision = evaluate_evidence(bare, store, BUYER, verification_policy=policy, now=NOW)
    assert decision.reasons == ("NOT_TRUSTED",)


# --- the size of a message ------------------------------------------------------------------------------


@pytest.mark.parametrize("length", [MAX_MESSAGE, MAX_MESSAGE + 1, 1_000_000])
def test_a_message_is_shortened_once_and_says_so(length):
    short = shorten("k" * length)
    assert len(short) <= MAX_MESSAGE and shorten(short) == short
    assert ("more characters" in short) is (length > MAX_MESSAGE)


def _huge_documents(env: AiRunStatementV2, v1: AuditEnvelopeV2) -> dict[str, str]:
    name = "k" * 1_900_000
    return {
        "duplicate key": f'{{"{name}": 1, "{name}": 1}}',
        "unknown report field": json.dumps({**v1.to_dict(), name: 1}),
        "schema": json.dumps({**v1.to_dict(), "schema": name}),
        "issue time": json.dumps({**v1.to_dict(), "issued_at": name}),
        "number": '{"a": 1' + "0" * 1_900_000 + ".0}",
        "timestamp field": json.dumps({**env.to_dict(), "regauditTimestamps": [{name: 1}]}),
    }


@pytest.mark.parametrize(
    "name",
    ["duplicate key", "unknown report field", "schema", "issue time", "number", "timestamp field"],
)
def test_untrusted_text_cannot_make_a_refusal_huge(name, signer, store):
    text = _huge_documents(_good("v2", signer), _good("v1", signer))[name]  # type: ignore[arg-type]
    verdict = verify_trusted(text, store)
    assert verdict.reasons == ("MALFORMED_REPORT",)
    assert 0 < len(verdict.detail) <= MAX_MESSAGE


def test_a_policy_error_is_short_too():
    name = "k" * 1_900_000
    for text in (f'{{"{name}": 1, "{name}": 1}}', json.dumps({name: 1})):
        with pytest.raises(PolicyFormatError) as caught:
            parse_policy(text)
        assert len(str(caught.value)) <= MAX_MESSAGE


def test_errors_keep_their_type_and_code():
    with pytest.raises(CanonicalError, match="duplicate object key 'a'"):
        loads_strict('{"a": 1, "a": 2}')
    error = EnvelopeFormatError("BAD_VALUE", "k" * 1_000_000)
    assert error.code == "BAD_VALUE" and str(error).startswith("BAD_VALUE: kkk")
    assert len(str(error)) <= MAX_MESSAGE


# --- lists that contain themselves or each other many times --------------------------------------------


def _shared(levels: int, leaf: Any = 0) -> list[Any]:
    """A list that is small in memory and has 2**levels leaves when written as JSON.

    Never let an assertion or an error print one: that walks every path.
    """
    out: list[Any] = [leaf, leaf]
    for _ in range(levels - 1):
        out = [out, out]
    return out


@pytest.mark.parametrize("fmt", FORMATS)
def test_shared_lists_are_refused_without_walking_every_path(fmt, signer, store):
    field = "result" if fmt == "v1" else "unknown"
    document = _good(fmt, signer).to_dict()
    document[field] = {"x": _shared(60)}
    before = time.process_time()
    verdict = verify_trusted(document, store)
    assert verdict.reasons == ("MALFORMED_REPORT",) and "too large" in verdict.detail
    assert time.process_time() - before < 5  # walking 2**60 paths would never end


@pytest.mark.parametrize("field", ["dp", "result", "parameter_set", "receipt"])
@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2])
def test_shared_lists_in_a_report_object_are_refused_before_it_is_copied(cls, field, signer, store):
    """``to_dict`` copies some fields path by path, so the object is measured first."""
    env = _good("v1", signer)
    values = {f.name: getattr(env, f.name, None) for f in dataclasses.fields(cls)}
    built = cls(**{**values, field: {"x": _shared(60)}})
    before = time.process_time()
    verdict = verify_trusted(built, store)
    assert verdict.reasons == ("MALFORMED_REPORT",) and "too large" in verdict.detail
    policy = VerificationPolicy(trust_store=store)
    assert verify(built, policy).blocking_reasons == ("MALFORMED_ENVELOPE",)
    assert time.process_time() - before < 5


def test_shared_lists_in_the_timestamps_of_a_statement_are_refused(signer, store):
    env = _good("v2", signer)
    assert isinstance(env, AiRunStatementV2)
    entry: Any = {"issuer": "tsa", "tokenB64": "AA==", "issuedAt": _shared(60)}
    built = dataclasses.replace(env, timestamps=(entry,))
    before = time.process_time()
    assert verify_trusted(built, store).reasons == ("MALFORMED_REPORT",)
    policy = VerificationPolicy(trust_store=store)
    assert verify(built, policy).blocking_reasons == ("MALFORMED_ENVELOPE",)
    assert time.process_time() - before < 5


@pytest.mark.parametrize(
    "leaf", ["s" * 1_000_000, 10**4299, -(10**4299)], ids=["str", "int", "neg"]
)
def test_a_repeated_long_value_counts_each_time(leaf, signer, store):
    document = _good("v1", signer).to_dict()
    document["result"] = {"x": _shared(14, leaf)}
    before = time.process_time()
    assert "too large" in verify_trusted(document, store).detail
    assert time.process_time() - before < 5


@pytest.mark.parametrize(
    "schema", [10**5000, 1, None, ["regaudit-fhe.report.v2"]], ids=["huge", "int", "none", "list"]
)
def test_a_schema_that_is_not_text_is_refused(schema, signer, store):
    """Python refuses to print an integer of more than 4,300 digits, so an error must not try to quote it."""
    document = {**_good("v1", signer).to_dict(), "schema": schema}
    assert verify_trusted(document, store).reasons == ("MALFORMED_REPORT",)
    assert evaluate_evidence(document, store, BUYER, now=NOW).reasons == ("NOT_TRUSTED",)


def test_a_number_that_cannot_be_written_is_refused(signer, store):
    document = _good("v1", signer).to_dict()
    document["result"] = {**document["result"], "extra": 10**5000}
    assert verify_trusted(document, store).reasons == ("MALFORMED_REPORT",)


def test_a_list_that_contains_itself_is_refused(signer, store):
    loop: list[Any] = []
    loop.extend([loop, loop])
    verdict = verify_trusted({**_good("v2", signer).to_dict(), "unknown": loop}, store)
    assert verdict.reasons == ("MALFORMED_REPORT",) and "nested too deeply" in verdict.detail


@pytest.mark.parametrize("depth, accepted", [(63, True), (64, False)])
def test_the_depth_limit_counts_the_deepest_path_to_a_shared_list(depth, accepted, signer):
    """A list first seen near the top must still be measured where it sits deepest."""
    shared: list[Any] = [0]
    deep: Any = shared
    for _ in range(depth - 1):
        deep = [deep]
    document = {**_good("v2", signer).to_dict(), "unknown": [shared, deep][1]}
    both = {**_good("v2", signer).to_dict(), "a": shared, "unknown": deep}
    for case in (document, both):
        if accepted:
            parse_ai_run_v2(case)
        else:
            with pytest.raises(EnvelopeFormatError, match="nested too deeply"):
                parse_ai_run_v2(case)


@pytest.mark.parametrize("fmt", FORMATS)
def test_ordinary_sharing_and_size_are_still_accepted(fmt, signer, store):
    """The same small list used twice is plain JSON, and a mapping may still be larger than the limit for text."""
    env = _good(fmt, signer)
    assert verify_trusted(env.to_dict(), store).trusted and verify_trusted(env, store).trusted
    if fmt == "v2":
        ignored = {"twice": [_shared(3)] * 2, "long": "s" * (MAX_INPUT_BYTES + 1)}
        assert verify_trusted({**env.to_dict(), "unknown": ignored}, store).trusted


def test_a_mapping_that_is_not_a_dict_is_refused(signer, store):
    class Odd(dict):  # type: ignore[type-arg]
        def __contains__(self, key: object) -> bool:
            raise RuntimeError("read in an unexpected way")

    assert verify_trusted(Odd(_good("v2", signer).to_dict()), store).reasons == (
        "MALFORMED_REPORT",
    )
    with pytest.raises(EnvelopeFormatError):
        parse_envelope_strict(Odd(_good("v1", signer).to_dict()))


# --- objects given straight to verify() -------------------------------------------------------------------


def _policy(profile: str, store: TrustStore, tmp_path: Any, **extra: Any) -> VerificationPolicy:
    return VerificationPolicy(
        profile=profile,
        trust_store=store,
        verifier_id="buyer",
        max_age=timedelta(days=30),
        replay_cache=SqliteReplayCache(tmp_path / "replay.sqlite"),
        replay_mode="check",
        now=lambda: NOW,
        **extra,
    )


def _object(cls: type, signer: rf.Signer, **changes: Any) -> Any:
    env = _good("v1", signer)
    values = {f.name: getattr(env, f.name, None) for f in dataclasses.fields(cls)}
    return cls(**{**values, **changes})


def _nested(depth: int) -> list[Any]:
    out: list[Any] = []
    for _ in range(depth):
        out = [out]
    return out


PROFILES = ["development", "confidential", "high-assurance", "secure-v1"]


def _fairness(result: dict[str, Any], signer: rf.Signer) -> AuditEnvelope:
    """A ``report.v1`` issued at ``ISSUED``: ``envelope`` always uses the current time."""
    env = envelope("fairness", result, signer=signer)
    env.issued_at = ISSUED.isoformat()
    body = canonical_json(env.signed_body())
    signature = base64.b64encode(signer.sign(body)).decode("ascii")
    env.receipt = {**env.receipt, "sha256": sha256_hex(body), "signature_b64": signature}
    return env


def _accepted_report(cls: type, signer: rf.Signer) -> Any:
    """A report that every profile accepts, except that only development accepts a ``report.v1``."""
    if cls is AuditEnvelope:
        return _fairness({"x": 1.5}, signer)
    return ai_run_envelope(
        signer=signer,
        deployment_id="lab-prod",
        issued_at=ISSUED,
        audience=["buyer"],
        subject={"name": "model-x", "sha256": MODEL},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": DATA}],
        claims=[_claim(0.93, "fraction", "holdout")],
    )


@pytest.fixture(scope="module")
def both(signer: rf.Signer) -> TrustStore:
    entry = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["ai_run", "fairness"],
    }
    return TrustStore.from_dict({"entries": {signer.key_id: entry}})


@pytest.mark.parametrize("value", [None, 5, 1.5], ids=["none", "int", "float"])
@pytest.mark.parametrize(
    "cls, profile", [(AuditEnvelope, "development"), *((AuditEnvelopeV2, p) for p in PROFILES)]
)
def test_every_field_of_the_wrong_type_is_refused_by_verify(
    cls, profile, value, signer, both, tmp_path
):
    """Only the changed field can be the reason: the report is accepted without the change."""
    good, policy = _accepted_report(cls, signer), _policy(profile, both, tmp_path)
    assert verify(good, policy).accepted
    for field in dataclasses.fields(cls):
        if getattr(good, field.name) is None and value is None:
            continue  # not a change
        result = verify(dataclasses.replace(good, **{field.name: value}), policy)
        # timestamps=None says the same as []: there are none.
        assert result.accepted is (field.name == "timestamps" and value is None), field.name
        if field.name in ("regulations", "input_commitments"):
            assert "MALFORMED_ENVELOPE" in result.blocking_reasons


@pytest.mark.parametrize("profile", PROFILES[1:])
@pytest.mark.parametrize("value", [None, 5, 1.5], ids=["none", "int", "float"])
def test_a_v1_field_of_the_wrong_type_never_raises_in_a_strict_profile(
    value, profile, signer, both, tmp_path
):
    """These profiles refuse every report.v1. The reason must be the field, and there must be no exception."""
    good, policy = _accepted_report(AuditEnvelope, signer), _policy(profile, both, tmp_path)
    assert "MALFORMED_ENVELOPE" not in verify(good, policy).blocking_reasons
    for field in dataclasses.fields(AuditEnvelope):
        result = verify(dataclasses.replace(good, **{field.name: value}), policy)
        assert not result.accepted, field.name


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("value", [5, b"buyer", bytearray(b"buyer")], ids=["int", "bytes", "array"])
def test_an_audience_that_is_not_a_list_is_refused(value, profile, signer, store, tmp_path):
    env = _object(AuditEnvelopeV2, signer, audience=value)
    result = verify(env, _policy(profile, store, tmp_path))
    assert not result.accepted and "MALFORMED_ENVELOPE" in result.blocking_reasons


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(
    "value",
    [[np.arange(3)], [np.zeros(0)], [np.zeros((2, 2)), "buyer"], ["x", [np.arange(2)]]],
    ids=["array", "empty", "before-the-name", "deeper"],
)
def test_an_audience_that_holds_an_array_is_refused(value, profile, signer, both, tmp_path):
    """Comparing an array with text gives an array, which is neither true nor false."""
    env = dataclasses.replace(_accepted_report(AuditEnvelopeV2, signer), audience=value)
    assert not verify(env, _policy(profile, both, tmp_path)).accepted


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(
    "value",
    ["buyer", "not-buyer-x", {"buyer": 1}, ["buyer", 5], [["buyer"]], 5],
    ids=["name", "part-of-a-name", "dict", "number-inside", "list-inside", "number"],
)
def test_a_signed_audience_that_is_not_a_list_of_names_is_refused(
    value, profile, signer, both, tmp_path
):
    """Text matched on any part of it, so a report for not-buyer-x was accepted by buyer."""
    good = _accepted_report(AuditEnvelopeV2, signer)
    policy = _policy(profile, both, tmp_path)
    if value != 5:  # a number cannot be signed as an audience
        good = _signed_again(dataclasses.replace(good, audience=value), signer)
        assert verify(good, policy).integrity_valid
        nobody = VerificationPolicy(trust_store=both, now=lambda: NOW)  # does not check for whom
        assert verify(good, nobody).blocking_reasons == ("MALFORMED_ENVELOPE",)
    else:
        good = dataclasses.replace(good, audience=value)
    result = verify(good, policy)
    assert not result.accepted
    assert {"MALFORMED_ENVELOPE", "AUDIENCE_MISMATCH"} <= set(result.blocking_reasons)


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(
    "value, accepted",
    [(["buyer"], True), (("other", "buyer"), True), (["not-buyer-x"], False), ([], False)],
)
def test_an_audience_names_a_verifier_only_in_full(
    value, accepted, profile, signer, both, tmp_path
):
    env = dataclasses.replace(_accepted_report(AuditEnvelopeV2, signer), audience=list(value))
    env = _signed_again(env, signer)
    if isinstance(value, tuple) and profile == "development":
        env.audience = value  # the strict profiles take only what a JSON parser makes
    result = verify(env, _policy(profile, both, tmp_path))
    assert result.accepted is accepted
    assert result.blocking_reasons == (() if accepted else ("AUDIENCE_MISMATCH",))


@pytest.mark.parametrize("profile", PROFILES)
def test_the_size_limit_is_for_the_whole_report_in_every_profile(profile, signer, both, tmp_path):
    """Two fields that are each under the limit and together over it, in a report that is signed as it stands."""
    policy = _policy(profile, both, tmp_path)
    good = _accepted_report(AuditEnvelopeV2, signer)
    for length, accepted in ((MAX_INPUT_BYTES, True), (2 * MAX_INPUT_BYTES + 1, False)):
        text = {"x": "s" * length}
        env = _signed_again(dataclasses.replace(good, parameter_set=text, dp=text), signer)
        result = verify(env, policy)
        assert result.accepted is accepted
        assert accepted or result.blocking_reasons == ("MALFORMED_ENVELOPE",)


def _statement(signer: rf.Signer) -> AiRunStatementV2:
    """An ``ai_run`` v2 statement that every profile accepts."""
    return ai_run_statement_v2(
        signer=signer,
        deployment_id="lab-prod",
        issued_at=ISSUED,
        audience=["buyer"],
        subject={"name": "model-x", "digest": {"sha256": MODEL}},
        inputs=[
            {
                "role": "evaluation_dataset",
                "resource": {"name": "holdout", "digest": {"sha256": DATA}},
            }
        ],
        claims=[_claim(0.93, "fraction", "holdout")],
    )


@pytest.mark.parametrize("profile", PROFILES)
def test_the_size_limit_is_for_the_whole_statement_in_every_profile(
    profile, signer, both, tmp_path
):
    """Timestamp entries that are each under the limit and together over it."""
    policy = _policy(profile, both, tmp_path)
    good = _statement(signer)
    assert verify(good, policy).accepted
    entry = {"issuer": "tsa", "tokenB64": "AAAA" * 1_000_000, "issuedAt": ISSUED.isoformat()}
    for count, accepted in ((1, True), (5, False)):
        built = dataclasses.replace(good, timestamps=tuple(dict(entry) for _ in range(count)))
        result = verify(built, policy)
        assert result.accepted is accepted
        assert accepted or result.blocking_reasons == ("MALFORMED_ENVELOPE",)


def _many(count: int, entry: dict[str, Any]) -> tuple[dict[str, Any], ...]:
    return (entry,) * count


# Small enough that code without the limits does not fill the memory here.
REPEATED = {
    "large": lambda: _many(1_000, {f"k{i}": 0 for i in range(10_000)}),
    "small": lambda: _many(100_000, {}),
    "iterator": lambda: itertools.repeat({f"k{i}": 0 for i in range(10_000)}, 1_000),
}


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize("shape", REPEATED)
def test_a_timestamp_entry_that_is_repeated_is_refused_before_it_is_read(
    shape, profile, signer, both, tmp_path, monkeypatch
):
    """``to_dict`` copies an entry each time it is used, so it must not be reached."""
    policy = _policy(profile, both, tmp_path)
    built = dataclasses.replace(_statement(signer), timestamps=REPEATED[shape]())
    copies: list[int] = []
    monkeypatch.setattr(AiRunStatementV2, "to_dict", lambda self: copies.append(1))
    assert verify(built, policy).blocking_reasons == ("MALFORMED_ENVELOPE",)
    assert verify_trusted(built, both, policy=policy).reasons == ("MALFORMED_REPORT",)
    assert evaluate_evidence(built, both, BUYER, now=NOW).reasons == ("NOT_TRUSTED",)
    assert copies == []


@pytest.mark.parametrize("shape", ["fields", "timestamps"])
def test_what_the_parts_of_a_report_share_is_walked_once(
    shape, signer, both, tmp_path, monkeypatch
):
    """The strict check takes each field, or each timestamp entry, in turn. A list in all of them is still one list."""
    calls: list[int] = []
    measure = report_v2._measure_plain_json

    def counted(value: Any, depth: int, known: Any) -> Any:
        calls.append(depth)
        return measure(value, depth, known)

    shared = [0] * 5_000
    if shape == "timestamps":
        entries = tuple({"issuer": "tsa", "x": shared} for _ in range(8))
        env: Any = dataclasses.replace(_statement(signer), timestamps=entries)
    else:
        env = _accepted_report(AuditEnvelopeV2, signer)
        env = dataclasses.replace(env, result=shared, dp=shared, parameter_set=shared)
    monkeypatch.setattr(report_v2, "_measure_plain_json", counted)
    assert not verify(env, _policy("confidential", both, tmp_path)).accepted
    assert 5_000 <= len(calls) < 6_000


@pytest.mark.parametrize(
    "value",
    ["buyer", "not-buyer-x", {"buyer": 1}, ["buyer", 5]],
    ids=["name", "part", "dict", "in"],
)
def test_a_self_signed_audience_that_is_not_a_list_of_names_is_invalid(value, signer):
    policy = VerificationPolicy(allow_self_signed=True, now=lambda: NOW)
    good = _signed_again(_accepted_report(AuditEnvelopeV2, signer), signer)
    assert verify(good, policy).trust_status == "SELF_SIGNED_ONLY"
    env = _signed_again(dataclasses.replace(good, audience=value), signer)
    result = verify(env, policy)
    assert result.trust_status == "INVALID" and not result.accepted
    assert result.blocking_reasons == ("MALFORMED_ENVELOPE",)


def test_the_whole_report_is_measured_before_its_fields_are_checked(
    signer, both, tmp_path, monkeypatch
):
    """The strict check takes each field alone, so it would read every field that is under the limit first."""
    calls: list[int] = []
    measure = report_v2._measure_plain_json

    def counted(value: Any, depth: int, known: Any) -> Any:
        calls.append(depth)
        return measure(value, depth, known)

    monkeypatch.setattr(report_v2, "_measure_plain_json", counted)
    policy = _policy("confidential", both, tmp_path)
    good = _accepted_report(AuditEnvelopeV2, signer)
    assert verify(good, policy).accepted and calls  # the strict check does run
    calls.clear()
    text = {"x": "s" * (2 * MAX_INPUT_BYTES + 1)}
    large = dataclasses.replace(good, parameter_set=text, dp=text)
    assert verify(large, policy).blocking_reasons == ("MALFORMED_ENVELOPE",)
    assert calls == []


@pytest.mark.parametrize("depth", [3, 500, 900])
def test_an_issue_time_that_is_not_text_is_never_quoted(depth):
    with pytest.raises(ValueError, match="^not an RFC 3339 timestamp: not text$"):
        rfc3339.parse_rfc3339(_nested(depth))  # type: ignore[arg-type]


@pytest.mark.parametrize("field", ["result", "parameter_set", "dp"])
@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2])
def test_a_deeply_nested_object_is_refused_by_verify(cls, field, signer, store):
    for depth in (100, 300, 400, 500, 900, 5000):
        env = _object(cls, signer, **{field: {"x": _nested(depth)}})
        result = verify(env, VerificationPolicy(trust_store=store, now=lambda: NOW))
        assert not result.accepted, depth


@pytest.mark.parametrize("field", ["issuer", "public_key_fingerprint", "deployment_id"])
@pytest.mark.parametrize("value", [np.arange(3), ["x"], {"x": 1}], ids=["array", "list", "dict"])
def test_a_container_where_text_belongs_is_refused_by_verify(field, value, signer):
    entry = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["ai_run"],
        "deployments": ["lab-prod"],
    }
    scoped = TrustStore.from_dict({"entries": {signer.key_id: entry}})
    env = _object(AuditEnvelopeV2, signer, **{field: value})
    policy = VerificationPolicy(trust_store=scoped, now=lambda: NOW)
    assert not verify(env, policy).accepted
    sha = _object(AuditEnvelopeV2, signer)
    sha.receipt = {**sha.receipt, "sha256": value}
    assert not verify(sha, policy).accepted


@pytest.mark.parametrize("timestamps", [5, "x", [5], [None]], ids=["int", "str", "ints", "nones"])
def test_timestamps_of_the_wrong_type_are_refused_by_verify(timestamps, signer, store):
    env = _object(AuditEnvelopeV2, signer, timestamps=timestamps)
    policy = VerificationPolicy(
        trust_store=store, now=lambda: NOW, timestamp_verifier=lambda digest, token: None
    )
    assert "MALFORMED_ENVELOPE" in verify(env, policy).blocking_reasons


class _Fresh(Mapping[str, Any]):
    """Builds a new list on every read, so the ids of the lists it returned before can be used again."""

    def __init__(self, last: Any) -> None:
        self._last = last

    def __getitem__(self, key: str) -> Any:
        return [self._last] if key == "c" else [0]

    def __iter__(self) -> Iterator[str]:
        return iter("abc")

    def __len__(self) -> int:
        return 3


def _object_array(value: Any) -> Any:
    out = np.empty(1, dtype=object)
    out[0] = value
    return out


@pytest.mark.parametrize(
    "field, wrap",
    [
        ("regulations", lambda v: collections.deque([v])),
        ("regulations", lambda v: collections.UserList([v])),
        ("regulations", lambda v: iter([v])),
        ("result", lambda v: {"x": _object_array(v)}),
        ("result", lambda v: {"x": np.broadcast_to(np.array("s" * 100_000), (1_000_000,))}),
        ("dp", _Fresh),
        ("dp", collections.UserDict),
    ],
    ids=["deque", "userlist", "iterator", "object-array", "text-array", "fresh", "userdict"],
)
@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2])
def test_shared_lists_in_other_containers_are_refused_by_verify(cls, field, wrap, signer, store):
    big = _shared(60)
    value = wrap({"x": big}) if wrap is collections.UserDict else wrap(big)
    env = _object(cls, signer, **{field: value})
    # Measured on its own first: if that lets the value through, verify() would never return.
    with pytest.raises(EnvelopeFormatError):
        assert_object_size(env)
    result = verify(env, VerificationPolicy(trust_store=store, now=lambda: NOW))
    assert result.blocking_reasons == ("MALFORMED_ENVELOPE",)


def test_a_type_that_is_not_plain_is_refused_even_if_it_holds_the_signed_values(signer, both):
    """Development used to accept these, because ``to_dict`` turns them into the signed values."""
    v1, v2 = (_accepted_report(cls, signer) for cls in (AuditEnvelope, AuditEnvelopeV2))
    policy = VerificationPolicy(trust_store=both, verifier_id="buyer", now=lambda: NOW)
    cases = [
        (v1, "regulations", collections.deque(v1.regulations)),
        (v1, "regulations", iter(v1.regulations)),
        (v1, "result", collections.UserDict(v1.result)),
        (v2, "audience", {"buyer": 1}.keys()),
        (v2, "audience", np.array(["buyer"])),
        (v2, "receipt", collections.ChainMap(v2.receipt)),
    ]
    for env, field, value in cases:
        assert verify(env, policy).accepted
        result = verify(dataclasses.replace(env, **{field: value}), policy)
        assert result.blocking_reasons == ("MALFORMED_ENVELOPE",), field


def test_plain_values_that_to_dict_converts_are_still_read(signer, both):
    """Tuples, numpy numbers and numeric arrays are signed as the JSON they stand for."""
    policy = VerificationPolicy(trust_store=both, verifier_id="buyer", now=lambda: NOW)
    v2 = _accepted_report(AuditEnvelopeV2, signer)
    assert verify(dataclasses.replace(v2, audience=tuple(v2.audience)), policy).accepted
    result = {
        "ints": np.arange(4),
        "rows": np.zeros((2, 3)),
        "none": np.zeros(0),
        "flags": np.array([True, False]),
        "number": np.float32(0.5),
        "count": np.int64(3),
        "pair": (1, 2),
    }
    env = _fairness(result, signer)
    env.result = result
    env.regulations = tuple(env.regulations)
    assert verify(env, policy).accepted


@pytest.mark.parametrize(
    "value",
    [
        [],
        {},
        [None, True, 0, -12, 1.5, 0.0],
        {"a": [[], [1]], "b": {"c": "text"}},
        [[1]] * 50,
        np.zeros((3, 4)),
        np.zeros((5, 0)),
        np.arange(10).reshape(2, 5, 1),
        np.array([True, False]),
        np.array(5),
        np.array(0.5),
        np.array(True),
    ],
)
def test_the_measured_size_is_never_above_the_real_one(value):
    """Otherwise a report just under the limit would be refused."""
    plain = value.tolist() if isinstance(value, np.ndarray) else value
    real = len(json.dumps(plain, separators=(",", ":")))
    assert 0 < _measure_size(value, {}) <= real
    assert 0 < _measure_plain_json(plain, 0, {})[1] <= real


def _broken_store(policy: VerificationPolicy) -> None:
    object.__setattr__(policy, "trust_store", {"entries": {}})


def _broken_age(policy: VerificationPolicy) -> None:
    object.__setattr__(policy, "max_age", 5)


def _broken_entry(policy: VerificationPolicy) -> None:
    assert policy.trust_store is not None
    entries = {
        k: dataclasses.replace(e, not_before="2020-01-01")  # type: ignore[arg-type]
        for k, e in policy.trust_store.entries.items()
    }
    object.__setattr__(
        policy, "trust_store", dataclasses.replace(policy.trust_store, entries=entries)
    )


@pytest.mark.parametrize("spoil", [_broken_store, _broken_age, _broken_entry])
@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2])
@pytest.mark.parametrize("extra", [False, True], ids=["plain", "extra-receipt-field"])
def test_a_mistake_in_the_policy_is_not_blamed_on_the_report(cls, extra, spoil, signer, both):
    """Also not when verify() accepts the report and the strict parser would not."""
    report = _accepted_report(cls, signer)
    if extra:
        report.receipt = {**report.receipt, "note": "x"}
    policy = VerificationPolicy(trust_store=both, now=lambda: NOW)
    assert verify(report, policy).accepted
    spoil(policy)
    with pytest.raises((TypeError, AttributeError)):
        verify(report, policy)


def _signed_again(env: Any, signer: rf.Signer) -> Any:
    v2 = isinstance(env, AuditEnvelopeV2)
    body = env.signing_input() if v2 else canonical_json(env.signed_body())
    signature = base64.b64encode(signer.sign(body)).decode("ascii")
    env.receipt = {**env.receipt, "sha256": sha256_hex(body), "signature_b64": signature}
    return env


@pytest.mark.parametrize(
    "cls, changes, receipt",
    [
        (AuditEnvelope, {"backend": None}, {}),
        (AuditEnvelope, {"parameter_set_hash": 5}, {}),
        (AuditEnvelope, {"algorithm_version": None}, {}),
        (AuditEnvelopeV2, {"backend": 5}, {}),
        (AuditEnvelopeV2, {"parameter_set_hash": None}, {}),
        (AuditEnvelopeV2, {"deployment_id": 5}, {}),
        (AuditEnvelopeV2, {"audit_run_id": None}, {}),
        (AuditEnvelopeV2, {}, {"signature_alg": 5}),
        (AuditEnvelopeV2, {}, {"key_id": 5}),
    ],
)
def test_a_mistake_in_the_policy_shows_for_an_odd_report_too(cls, changes, receipt, signer, both):
    """The issuer signed an odd value and development accepts it. A broken policy must not read as a broken report."""
    env = _signed_again(dataclasses.replace(_accepted_report(cls, signer), **changes), signer)
    env.receipt = {**env.receipt, **receipt}
    policy = VerificationPolicy(trust_store=both, verifier_id="buyer", now=lambda: NOW)
    assert verify(env, policy).accepted
    _broken_age(policy)
    with pytest.raises(TypeError):
        verify(env, policy)


def test_verify_still_refuses_to_take_anything_but_a_report(both):
    with pytest.raises(TypeError, match="expects an AuditEnvelope"):
        verify({}, VerificationPolicy(trust_store=both))  # type: ignore[arg-type]


def _record_chain(levels: int) -> Any:
    """A record whose two fields hold the same record, and so on: small in memory, 2**levels leaves."""
    kind = np.dtype([("a", "O"), ("b", "O")])
    out: Any = 0
    for _ in range(levels):
        cell = np.empty((), dtype=kind)
        cell["a"] = cell["b"] = out
        out = cell[()]
    return out


def _overlapping_record(fields: int, width: int) -> Any:
    """Many fields that all name the same bytes: small in memory, large once each field is read."""
    kind = np.dtype(
        {
            "names": [f"f{i}" for i in range(fields)],
            "formats": [f"U{width}"] * fields,
            "offsets": [0] * fields,
            "itemsize": 4 * width,
        }  # type: ignore[call-overload]
    )
    out = np.zeros((), dtype=kind)
    out["f0"] = "x" * width
    return out


def _chain_maps(levels: int) -> Any:
    out: Any = {}
    for _ in range(levels):
        out = collections.ChainMap(out, out)
    return out


@pytest.mark.parametrize("profile", PROFILES)
@pytest.mark.parametrize(
    "make",
    [
        lambda: np.broadcast_to(np.array("a", dtype="U1000000"), (1_000_000,)),
        lambda: np.broadcast_to(np.array(b"a", dtype="S1000000"), (1_000_000,)),
        lambda: _record_chain(60),
        lambda: memoryview(np.zeros((2, 2))),  # type: ignore[arg-type]
        lambda: _overlapping_record(2000, 1000),
        lambda: np.zeros((10**9, 0)),
        lambda: np.broadcast_to(np.zeros(1), (8_000_000,) + (1,) * 50),
        lambda: _chain_maps(60),
        lambda: types.SimpleNamespace(a=np.broadcast_to(np.zeros(1), (10**14,))),
        threading.Lock,
    ],
    ids=[
        "wide-text",
        "wide-bytes",
        "records",
        "memoryview",
        "overlapping-record",
        "empty-rows",
        "many-dimensions",
        "chain-maps",
        "opaque",
        "lock",
    ],
)
@pytest.mark.parametrize("cls", [AuditEnvelope, AuditEnvelopeV2])
def test_costly_or_unreadable_arrays_are_refused_at_once(
    cls, make, profile, signer, both, tmp_path
):
    bad = make()
    for value in ({"x": bad}, bad):
        env = dataclasses.replace(_accepted_report(cls, signer), result=value)
        before = time.process_time()
        result = verify(env, _policy(profile, both, tmp_path))
        assert result.blocking_reasons == ("MALFORMED_ENVELOPE",)
        assert verify_trusted(env, both).reasons == ("MALFORMED_REPORT",)
        assert time.process_time() - before < 2


@pytest.mark.parametrize("extra", [{1: 2, "z": 3}, {10**5000: 1}], ids=["mixed", "huge"])
def test_a_policy_with_names_that_are_not_text_is_refused(extra):
    rule = {"kind": "evaluation_metric", "metric": "a", "comparison": ">=", "threshold": 0}
    good = {"policy_version": 1, "require": [rule]}
    for bad in ({**good, **extra}, {**good, "require": [{**rule, **extra}]}):
        with pytest.raises(PolicyFormatError, match="names must be strings"):
            parse_policy(bad)
