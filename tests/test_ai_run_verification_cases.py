"""``ai_run`` evidence through the verifier's audience, unknown-key, key-lifecycle and replay checks.

An ``ai_run`` report uses the same verifier as every other report. These tests pin that each of those checks
applies to it, through ``verify_trusted`` and through the buyer's ``evaluate_evidence``, which must refuse
whatever verification refuses. Synthetic keys and values only.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest

import regaudit_fhe as rf
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.evidence_policy import evaluate_evidence, parse_policy
from regaudit_fhe.replay import ReplayStateError, SqliteReplayCache
from regaudit_fhe.report_v2 import AuditEnvelopeV2
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.verification import TimestampEvidence, TrustHistory, VerificationPolicy

UTC = timezone.utc
ISSUED = datetime(2026, 9, 1, 12, 0, tzinfo=UTC)
BOUNDARY = datetime(2026, 9, 15, 0, 0, tzinfo=UTC)
NOW = datetime(2026, 10, 10, 12, 0, tzinfo=UTC)
FRESH = TrustHistory(as_of=NOW - timedelta(hours=1), authenticated=True)
SEC = timedelta(seconds=1)
MAX_AGE = timedelta(days=90)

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


def _signer(issuer: str = "eval-lab", key_id: str = "lab-1") -> rf.Signer:
    return rf.Signer.generate(issuer=issuer, key_id=key_id)


def _store(signer: rf.Signer, **over) -> TrustStore:
    entry = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["ai_run"],
    }
    entry.update(over)
    return TrustStore.from_dict({"entries": {signer.key_id: entry}})


def _env(signer: rf.Signer, *, value: float = 0.93, **kw) -> AuditEnvelopeV2:
    kw.setdefault("issued_at", ISSUED)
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
                "method": "top-1 on the holdout set, one run",
                "dataset": "holdout",
            }
        ],
        **kw,
    )


def _text(env: AuditEnvelopeV2) -> str:
    return json.dumps(env.to_dict())


def _tsa(gen_time: datetime):
    """A pinned timestamp verifier that vouches for ``gen_time``, and a way to attach its token to a report."""

    def verifier(digest: bytes, token: bytes):
        return TimestampEvidence(gen_time, timedelta(0)) if token == b"ok:" + digest else None

    def attach(env: AuditEnvelopeV2) -> AuditEnvelopeV2:
        return env.with_timestamp(
            issuer="t", token=b"ok:" + env.sealed_digest(), issued_at=gen_time
        )

    return verifier, attach


def _vp(**kw) -> VerificationPolicy:
    return VerificationPolicy(now=lambda: NOW, **kw)


def _strict(store: TrustStore, cache: SqliteReplayCache, **kw) -> VerificationPolicy:
    return _vp(
        profile="confidential",
        trust_store=store,
        max_age=MAX_AGE,
        replay_mode="record",
        replay_cache=cache,
        **kw,
    )


def _verified(report: str, store: TrustStore, vp: VerificationPolicy):
    out = rf.verify_trusted(report, store, policy=vp)
    return out.trusted, out.reasons


def _decision(report: str, store: TrustStore, vp: VerificationPolicy | None = None):
    return evaluate_evidence(report, store, POLICY, verification_policy=vp, now=NOW)


def _refused(report: str, store: TrustStore, vp: VerificationPolicy, code: str) -> None:
    """Verification refuses with ``code``, and the buyer's decision refuses as NOT_TRUSTED, never as a policy pass."""
    trusted, reasons = _verified(report, store, vp)
    assert not trusted and code in reasons, reasons
    decision = _decision(report, store, vp)
    assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)


def _accepted(report: str, store: TrustStore, vp: VerificationPolicy) -> None:
    """Accepted by verification and by the buyer's decision.

    Under replay recording only the decision runs: presenting the same report a second time would be a replay.
    """
    if vp.replay_mode != "record":
        trusted, reasons = _verified(report, store, vp)
        assert trusted, reasons
    decision = _decision(report, store, vp)
    assert decision.accepted and decision.reasons == (), decision.reasons


# ----------------------------------------------------------------------------- audience


def test_a_report_for_this_verifier_is_accepted():
    s = _signer()
    _accepted(_text(_env(s, audience=["buyer-a"])), _store(s), _vp(verifier_id="buyer-a"))


def test_a_report_for_another_verifier_is_refused():
    s = _signer()
    report = _text(_env(s, audience=["buyer-a"]))
    _refused(report, _store(s), _vp(verifier_id="buyer-b"), "AUDIENCE_MISMATCH")


def test_outside_development_a_named_audience_needs_a_verifier_id(tmp_path):
    s = _signer()
    report = _text(_env(s, audience=["buyer-a"]))
    store = _store(s)
    refused = _strict(store, SqliteReplayCache(tmp_path / "refused.db"))
    _refused(report, store, refused, "AUDIENCE_MISMATCH")
    named = _strict(store, SqliteReplayCache(tmp_path / "named.db"), verifier_id="buyer-a")
    _accepted(report, store, named)


def test_development_accepts_a_named_audience_without_a_verifier_id():
    """The development profile does not ask who the verifier is. The strict profiles do (the test above)."""
    s = _signer()
    _accepted(_text(_env(s, audience=["buyer-a"])), _store(s), _vp())


def test_high_assurance_refuses_a_report_that_names_no_audience(tmp_path):
    s = _signer()
    store = _store(s)
    vp = _vp(
        profile="high-assurance",
        trust_store=store,
        verifier_id="buyer-a",
        max_age=MAX_AGE,
        replay_mode="record",
        replay_cache=SqliteReplayCache(tmp_path / "replay.db"),
    )
    _refused(_text(_env(s)), store, vp, "AUDIENCE_MISMATCH")


def test_the_audience_is_signed():
    s = _signer()
    body = _env(s, audience=["buyer-a"]).to_dict()
    body["audience"] = ["buyer-b"]
    _refused(json.dumps(body), _store(s), _vp(verifier_id="buyer-b"), "SIGNATURE_INVALID")


# ----------------------------------------------------------------------------- unknown or substituted keys


def test_a_key_id_that_is_not_in_the_store_is_refused():
    report = _text(_env(_signer(key_id="lab-1")))
    _refused(report, _store(_signer(key_id="lab-2")), _vp(), "ISSUER_UNKNOWN")


def test_another_key_under_an_enrolled_key_id_is_refused():
    """Same issuer name and key id as the enrolled entry, different private key."""
    report = _text(_env(_signer()))
    _refused(report, _store(_signer()), _vp(), "FINGERPRINT_MISMATCH")


def test_an_enrolled_key_that_names_another_issuer_is_refused():
    enrolled = _signer(issuer="eval-lab")
    claims_other = rf.Signer(
        issuer="other-lab",
        key_id=enrolled.key_id,
        private_key=enrolled.private_key,
        public_key=enrolled.public_key,
    )
    _refused(_text(_env(claims_other)), _store(enrolled), _vp(), "ISSUER_MISMATCH")


def test_a_buyer_allow_list_cannot_accept_an_unknown_key():
    """Naming the issuer in the buyer's policy does not enrol its key."""
    report = _text(_env(_signer()))
    allow = parse_policy(
        {
            "policy_version": 1,
            "allowed_issuers": ["eval-lab"],
            "allowed_key_ids": ["lab-1"],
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
    decision = evaluate_evidence(report, _store(_signer(key_id="lab-2")), allow, now=NOW)
    assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)


# ----------------------------------------------------------------------------- key not yet valid


def test_a_key_used_before_its_not_before_time_is_refused():
    s = _signer()
    store = _store(s, not_before=BOUNDARY.isoformat())
    _refused(_text(_env(s, issued_at=ISSUED)), store, _vp(), "KEY_NOT_YET_VALID")


# ----------------------------------------------------------------------------- retired key


def _retired(s: rf.Signer) -> TrustStore:
    return _store(s, status="retired", retired_at=BOUNDARY.isoformat())


def test_a_retired_key_without_authenticated_time_is_refused():
    """The report says it was issued before retirement, but only the signer says so."""
    s = _signer()
    assert ISSUED < BOUNDARY
    report = _text(_env(s))
    _refused(report, _retired(s), _vp(trust_history=FRESH), "KEY_RETIRED_NO_CHRONOLOGY")


def test_a_retired_key_with_authenticated_time_before_retirement_is_accepted():
    s = _signer()
    verifier, attach = _tsa(BOUNDARY - timedelta(days=1))
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    _accepted(_text(attach(_env(s))), _retired(s), vp)


def test_the_buyer_policy_still_applies_to_a_report_from_a_retired_key():
    s = _signer()
    verifier, attach = _tsa(BOUNDARY - timedelta(days=1))
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    decision = _decision(_text(attach(_env(s, value=0.5))), _retired(s), vp)
    assert not decision.accepted and decision.reasons == ("RULE_0_THRESHOLD_NOT_MET",)


@pytest.mark.parametrize("offset", [timedelta(0), SEC, timedelta(days=1)])
def test_a_retired_key_signing_at_or_after_retirement_is_refused(offset):
    s = _signer()
    verifier, attach = _tsa(BOUNDARY + offset)
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    _refused(_text(attach(_env(s))), _retired(s), vp, "SIGNED_AFTER_RETIREMENT")


def test_a_retired_key_needs_a_fresh_trust_history():
    s = _signer()
    verifier, attach = _tsa(BOUNDARY - timedelta(days=1))
    vp = _vp(timestamp_verifier=verifier)
    _refused(_text(attach(_env(s))), _retired(s), vp, "TRUST_STORE_FRESHNESS_UNPROVEN")


@pytest.mark.parametrize(
    ("issued", "accepted"), [(BOUNDARY - SEC, True), (BOUNDARY, False), (BOUNDARY + SEC, False)]
)
def test_signer_asserted_time_for_a_retired_key_in_development(issued, accepted):
    """Development may take the signer's own time for a retired key, and says the time is unauthenticated."""
    s = _signer()
    vp = _vp(historical_acceptance="signer-asserted")
    report = _text(_env(s, issued_at=issued))
    if accepted:
        _accepted(report, _retired(s), vp)
        assert (
            "CHRONOLOGY_UNAUTHENTICATED"
            in rf.verify_trusted(report, _retired(s), policy=vp).reasons
        )
    else:
        _refused(report, _retired(s), vp, "SIGNED_AFTER_RETIREMENT")


# ----------------------------------------------------------------------------- compromised key


def _compromised(s: rf.Signer, boundary: datetime | None = BOUNDARY) -> TrustStore:
    if boundary is None:
        return _store(s, status="compromised")
    return _store(s, status="compromised", compromised_from=boundary.isoformat())


def test_a_compromised_key_with_no_known_boundary_is_refused_whatever_the_time():
    s = _signer()
    verifier, attach = _tsa(ISSUED)
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    report = _text(attach(_env(s)))
    _refused(report, _compromised(s, None), vp, "KEY_COMPROMISED_NO_CHRONOLOGY")


def test_a_compromised_key_without_authenticated_time_is_refused():
    s = _signer()
    report = _text(_env(s))
    _refused(report, _compromised(s), _vp(trust_history=FRESH), "KEY_COMPROMISED_NO_CHRONOLOGY")


def test_signer_asserted_time_never_accepts_a_report_from_a_compromised_key():
    """Unlike a retired key, the development profile's signer-asserted time does not apply here."""
    s = _signer()
    vp = _vp(historical_acceptance="signer-asserted", trust_history=FRESH)
    report = _text(_env(s, issued_at=BOUNDARY - timedelta(days=10)))
    _refused(report, _compromised(s), vp, "KEY_COMPROMISED_NO_CHRONOLOGY")


def test_a_compromised_key_with_authenticated_time_before_the_boundary_is_accepted():
    s = _signer()
    verifier, attach = _tsa(BOUNDARY - timedelta(days=1))
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    _accepted(_text(attach(_env(s))), _compromised(s), vp)


@pytest.mark.parametrize("offset", [timedelta(0), SEC, timedelta(days=1)])
def test_a_compromised_key_signing_at_or_after_the_boundary_is_refused(offset):
    s = _signer()
    verifier, attach = _tsa(BOUNDARY + offset)
    vp = _vp(timestamp_verifier=verifier, trust_history=FRESH)
    _refused(_text(attach(_env(s))), _compromised(s), vp, "SIGNED_AFTER_COMPROMISE")


def test_a_compromised_key_needs_a_fresh_trust_history():
    s = _signer()
    verifier, attach = _tsa(BOUNDARY - timedelta(days=1))
    vp = _vp(timestamp_verifier=verifier)
    _refused(_text(attach(_env(s))), _compromised(s), vp, "TRUST_STORE_FRESHNESS_UNPROVEN")


# ----------------------------------------------------------------------------- replay


def test_ai_run_evidence_is_reusable_when_replay_checking_is_off():
    """The default: the same signed report can be presented and accepted any number of times."""
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    for _ in range(3):
        _accepted(report, store, _vp())
    assert rf.verify_trusted(report, store, policy=_vp()).result.consumption == "NOT_CHECKED"


def test_with_replay_recording_the_same_report_is_accepted_once(tmp_path):
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    vp = _strict(store, SqliteReplayCache(tmp_path / "replay.db"))
    first = rf.verify_trusted(report, store, policy=vp)
    assert first.trusted and first.result.consumption == "RECORDED_LOCAL"
    _refused(report, store, vp, "REPLAY_DETECTED")


def test_replay_check_mode_does_not_consume_the_report(tmp_path):
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    db = tmp_path / "replay.db"
    # With replay on, max_age is needed here: without it the store's 30-day retention bounds the age, and the
    # report is 39 days old.
    check = _vp(replay_mode="check", replay_cache=SqliteReplayCache(db), max_age=MAX_AGE)
    record = _vp(replay_mode="record", replay_cache=SqliteReplayCache(db), max_age=MAX_AGE)
    _accepted(report, store, check)
    _accepted(report, store, check)
    assert rf.verify_trusted(report, store, policy=record).trusted
    _refused(report, store, check, "REPLAY_DETECTED")


def test_the_replay_record_survives_a_new_cache_on_the_same_file(tmp_path):
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    db = tmp_path / "replay.db"
    assert rf.verify_trusted(report, store, policy=_strict(store, SqliteReplayCache(db))).trusted
    _refused(report, store, _strict(store, SqliteReplayCache(db)), "REPLAY_DETECTED")


def test_replay_protection_is_local_to_one_store(tmp_path):
    """A second verifier with its own replay file accepts the same report: nothing is shared between stores."""
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    assert rf.verify_trusted(
        report, store, policy=_strict(store, SqliteReplayCache(tmp_path / "a.db"))
    ).trusted
    _accepted(report, store, _strict(store, SqliteReplayCache(tmp_path / "b.db")))


def test_a_new_signature_over_the_same_statement_is_not_a_replay(tmp_path):
    """Replay is checked per signed report (key id and audit run id), not per claim: re-issuing is a new report."""
    s = _signer()
    store = _store(s)
    vp = _strict(store, SqliteReplayCache(tmp_path / "replay.db"))
    _accepted(_text(_env(s)), store, vp)
    _accepted(_text(_env(s)), store, vp)


def test_a_second_report_reusing_an_audit_run_id_is_refused(tmp_path):
    s = _signer()
    store = _store(s)
    run = str(uuid.UUID("00000000-0000-4000-8000-000000000001"))
    vp = _strict(store, SqliteReplayCache(tmp_path / "replay.db"))
    _accepted(_text(_env(s, audit_run_id=run)), store, vp)
    _refused(_text(_env(s, value=0.95, audit_run_id=run)), store, vp, "REPLAY_DETECTED")


def test_the_same_audit_run_id_under_another_key_is_not_a_replay(tmp_path):
    first, second = _signer(key_id="lab-1"), _signer(key_id="lab-2")
    store = TrustStore.from_dict(
        {
            "entries": {
                s.key_id: {
                    "issuer": s.issuer,
                    "public_key_pem": s.public_key_pem(),
                    "status": "active",
                    "primitives": ["ai_run"],
                }
                for s in (first, second)
            }
        }
    )
    run = str(uuid.UUID("00000000-0000-4000-8000-000000000002"))
    vp = _strict(store, SqliteReplayCache(tmp_path / "replay.db"))
    _accepted(_text(_env(first, audit_run_id=run)), store, vp)
    _accepted(_text(_env(second, audit_run_id=run)), store, vp)


# ----------------------------------------------------------------------------- replay and the buyer's rules
# With replay recording on, evaluate_evidence checks the replay store before the buyer's rules and records the report
# only when the decision accepts it, so a report the rules reject is not used up.

STRICTER = parse_policy(
    {
        "policy_version": 1,
        "require": [
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "comparison": ">=",
                "threshold": 0.99,
            }
        ],
    }
)


class _RacingCache(SqliteReplayCache):
    """Another verifier on the same file records the report between this evaluation's check and its record."""

    def record(self, key_id, run_id, *, now, retain):
        assert SqliteReplayCache(self._path).record(key_id, run_id, now=now, retain=retain)
        return super().record(key_id, run_id, now=now, retain=retain)


class _FailingRecord(SqliteReplayCache):
    """Checking works; recording fails, as a full disk or a read-only file would make it."""

    def record(self, key_id, run_id, *, now, retain):
        raise ReplayStateError("cannot write the replay file")


def _seen(report: str, store: TrustStore, db) -> bool:
    """Whether the replay file holds this report, asked by a check-mode verification, which records nothing."""
    check = _vp(replay_mode="check", replay_cache=SqliteReplayCache(db), max_age=MAX_AGE)
    return "REPLAY_DETECTED" in rf.verify_trusted(report, store, policy=check).reasons


def test_with_recording_a_report_the_buyer_rejects_is_not_recorded(tmp_path):
    s = _signer()
    report, store = _text(_env(s, value=0.93)), _store(s)
    db = tmp_path / "replay.db"
    vp = _strict(store, SqliteReplayCache(db))
    rejected = evaluate_evidence(report, store, STRICTER, verification_policy=vp, now=NOW)
    assert not rejected.accepted and rejected.reasons == ("RULE_0_THRESHOLD_NOT_MET",)
    assert not _seen(report, store, db)
    # The same report under a rule it meets is accepted, and only now used up.
    assert _decision(report, store, vp).accepted
    assert _seen(report, store, db)
    again = _decision(report, store, vp)
    assert not again.accepted and again.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in again.verification.reasons


def test_with_recording_an_accepted_report_is_recorded_once(tmp_path):
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    vp = _strict(store, SqliteReplayCache(tmp_path / "replay.db"))
    first = _decision(report, store, vp)
    assert first.accepted and first.verification.result.consumption == "RECORDED_LOCAL"
    again = _decision(report, store, vp)
    assert not again.accepted and again.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in again.verification.reasons


def test_a_report_already_recorded_is_refused_before_the_rules_run(tmp_path):
    s = _signer()
    report, store = _text(_env(s, value=0.93)), _store(s)
    db = tmp_path / "replay.db"
    assert rf.verify_trusted(report, store, policy=_strict(store, SqliteReplayCache(db))).trusted
    # Under rules it also fails: verification refuses first, so the decision names no rule.
    vp = _strict(store, SqliteReplayCache(db))
    decision = evaluate_evidence(report, store, STRICTER, verification_policy=vp, now=NOW)
    assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in decision.verification.reasons


def test_a_report_recorded_by_another_verifier_during_the_evaluation_is_refused(tmp_path):
    """The check passes and the rules accept, but another verifier records the report first: one acceptance only."""
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    decision = _decision(report, store, _strict(store, _RacingCache(tmp_path / "replay.db")))
    assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_DETECTED" in decision.verification.reasons


def test_a_replay_store_that_cannot_record_refuses_the_report(tmp_path):
    s = _signer()
    report, store = _text(_env(s)), _store(s)
    decision = _decision(report, store, _strict(store, _FailingRecord(tmp_path / "replay.db")))
    assert not decision.accepted and decision.reasons == ("NOT_TRUSTED",)
    assert "REPLAY_STATE_UNAVAILABLE" in decision.verification.result.blocking_reasons


def test_a_report_the_rules_reject_never_reaches_the_record_step(tmp_path):
    s = _signer()
    report, store = _text(_env(s, value=0.93)), _store(s)
    vp = _strict(store, _FailingRecord(tmp_path / "replay.db"))
    decision = evaluate_evidence(report, store, STRICTER, verification_policy=vp, now=NOW)
    assert not decision.accepted and decision.reasons == ("RULE_0_THRESHOLD_NOT_MET",)


def test_evaluating_with_replay_check_leaves_the_report_unused(tmp_path):
    s = _signer()
    report, store = _text(_env(s, value=0.93)), _store(s)
    db = tmp_path / "replay.db"
    check = _vp(replay_mode="check", replay_cache=SqliteReplayCache(db), max_age=MAX_AGE)
    rejected = evaluate_evidence(report, store, STRICTER, verification_policy=check, now=NOW)
    assert not rejected.accepted and rejected.reasons == ("RULE_0_THRESHOLD_NOT_MET",)
    accepted = evaluate_evidence(report, store, POLICY, verification_policy=check, now=NOW)
    assert accepted.accepted and accepted.verification.result.consumption == "CHECKED_NOT_CONSUMED"
    assert not _seen(report, store, db)
    _accepted(report, store, _strict(store, SqliteReplayCache(db)))
