"""A buyer's ``ai_run`` workflow on the command line alone: ``trust add --primitive`` and ``evaluate``.

``trust add --primitive NAME`` scopes an enrolled key to the primitives named (repeatable). Without it an entry
covers every audit primitive and not ``ai_run``, as before.

``evaluate`` runs ``evaluate_evidence``: verification against the trust store, then the buyer's policy file.

0  accepted: a trusted issuer signed a statement that meets every rule of the policy
1  well-formed report rejected (not trusted, wrong primitive, or a rule or check of the policy failed)
2  invalid input or command usage (malformed report or policy, unreadable file, bad option)
3  the trust store or replay store that was given is unusable, or verification is not possible

stdout carries the JSON decision only for exit 0 and 1. Synthetic keys only.
"""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe._keys import spki_fingerprint
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.cli import main

MODEL = "a" * 64
DATA = "b" * 64
MEANING = (
    "It does not mean the model was tested, the metric is true, or any regulation is satisfied."
)


def _signer(key_id: str = "lab-1", issuer: str = "eval-lab") -> rf.Signer:
    return rf.Signer.generate(issuer=issuer, key_id=key_id)


def _ai_run(signer, *, value=0.93, issued=None, audience=None) -> str:
    env = ai_run_envelope(
        signer=signer,
        deployment_id="lab-ci",
        issued_at=issued or datetime.now(timezone.utc) - timedelta(minutes=1),
        audience=audience,
        subject={"name": "model-x", "sha256": MODEL},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": DATA}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": value,
                "unit": "fraction",
                "method": "top-1, one run",
                "dataset": "holdout",
            }
        ],
    )
    return json.dumps(env.to_dict())


def _fairness(signer) -> str:
    env = rf.envelope_v2(
        "fairness",
        rf.audit_fairness(
            np.array([1.0, 0.0, 1.0, 0.0]),
            np.array([1.0, 0.0, 0.0, 0.0]),
            np.array([1.0, 1.0, 0.0, 0.0]),
            np.array([0.0, 0.0, 1.0, 1.0]),
        ),
        signer=signer,
        deployment_id="lab-ci",
        issued_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    return json.dumps(env.to_dict())


def _policy(**over) -> dict:
    base = {
        "policy_version": 1,
        "allowed_key_ids": ["lab-1"],
        "max_age_days": 30,
        "subject_sha256": MODEL,
        "require": [
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "comparison": ">=",
                "threshold": 0.9,
                "unit": "fraction",
                "dataset_sha256": DATA,
            }
        ],
    }
    base.update(over)
    return base


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


@pytest.fixture
def lab(tmp_path: Path):
    """The issuer's key, its public key file and fingerprint, and paths for the buyer's files."""
    s = _signer()
    pub = tmp_path / "lab.pub"
    pub.write_text(s.public_key_pem())

    class Lab:
        signer = s
        dir = tmp_path
        public_key = str(pub)
        fingerprint = spki_fingerprint(s.public_key_pem())
        store = str(tmp_path / "store.json")

        def write(self, name: str, text: str) -> str:
            path = tmp_path / name
            path.write_text(text)
            # Whatever the umask: a strict profile refuses a policy that others can change.
            path.chmod(0o600)
            return str(path)

    return Lab()


def _add(capsys, lab, *extra: str, key_id: str = "lab-1", issuer: str = "eval-lab"):
    return run(
        capsys, "trust", "add", "--store", lab.store, "--key-id", key_id, "--issuer", issuer,
        "--public-key", lab.public_key, "--fingerprint", lab.fingerprint, *extra,
    )  # fmt: skip


def _evaluate(capsys, lab, report: str, policy: str, *extra: str):
    return run(
        capsys, "evaluate", "--input", report, "--trusted-keys", lab.store, "--policy", policy, *extra
    )  # fmt: skip


def _entry(lab) -> dict:
    return json.loads(Path(lab.store).read_text())["entries"]["lab-1"]


# ----------------------------------------------------------------------------- trust add --primitive


def test_trust_add_with_primitive_ai_run_lets_verify_accept_an_ai_run_report(capsys, lab):
    code, out, err = _add(capsys, lab, "--primitive", "ai_run")
    assert code == 0, err
    assert _entry(lab)["primitives"] == ["ai_run"]
    assert json.loads(out)["primitives"] == ["ai_run"]
    report = lab.write("report.json", _ai_run(lab.signer))
    code, out, err = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    assert code == 0, err
    assert json.loads(out)["trust_status"] == "TRUSTED"


def test_trust_add_without_primitive_is_unchanged_and_still_refuses_ai_run(capsys, lab):
    code, out, err = _add(capsys, lab)
    assert code == 0, err
    assert "primitives" not in _entry(lab)
    assert "primitives" not in json.loads(out)
    report = lab.write("report.json", _ai_run(lab.signer))
    code, out, err = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    assert code == 1
    assert json.loads(out)["reason"] == "PRIMITIVE_NOT_ALLOWED"


def test_the_primitive_refusal_says_how_to_scope_the_key(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    report = lab.write("report.json", _ai_run(lab.signer))
    code, _, err = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    assert code == 1
    assert "not accepted: INVALID (PRIMITIVE_NOT_ALLOWED)" in err
    assert "--primitive ai_run" in err


def test_several_primitives_are_stored_sorted(capsys, lab):
    code, out, err = _add(capsys, lab, "--primitive", "fairness", "--primitive", "ai_run")
    assert code == 0, err
    assert _entry(lab)["primitives"] == ["ai_run", "fairness"]
    assert json.loads(out)["primitives"] == ["ai_run", "fairness"]


def test_a_scoped_key_is_refused_for_a_primitive_it_does_not_name(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run")[0] == 0
    report = lab.write("fairness.json", _fairness(lab.signer))
    code, out, _ = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    assert code == 1
    assert json.loads(out)["reason"] == "PRIMITIVE_NOT_ALLOWED"


def test_an_unknown_primitive_is_a_usage_error_and_nothing_is_written(capsys, lab):
    with pytest.raises(SystemExit) as exc:
        _add(capsys, lab, "--primitive", "accuracy")
    assert exc.value.code == 2
    assert not Path(lab.store).exists()


def test_a_primitive_named_twice_is_refused_and_nothing_is_written(capsys, lab):
    code, out, err = _add(capsys, lab, "--primitive", "ai_run", "--primitive", "ai_run")
    assert code == 2
    assert out == ""
    assert "ai_run" in err and "more than once" in err
    assert not Path(lab.store).exists()


def test_the_same_scoped_enrolment_again_is_idempotent(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run")[0] == 0
    before = Path(lab.store).read_bytes()
    code, out, err = _add(capsys, lab, "--primitive", "ai_run")
    assert code == 0, err
    assert json.loads(out)["already_enrolled"] is True
    assert Path(lab.store).read_bytes() == before


@pytest.mark.parametrize(
    ("first", "second"),
    [
        ((), ("--primitive", "ai_run")),
        (("--primitive", "ai_run"), ()),
        (("--primitive", "ai_run"), ("--primitive", "fairness")),
    ],
)
def test_the_scope_of_an_enrolled_key_is_never_replaced(capsys, lab, first, second):
    assert _add(capsys, lab, *first)[0] == 0
    before = Path(lab.store).read_bytes()
    code, out, err = _add(capsys, lab, *second)
    assert code == 2
    assert out == ""
    assert "already enrolled" in err
    assert Path(lab.store).read_bytes() == before


def test_trust_list_shows_the_scope_of_a_scoped_key_only(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run")[0] == 0
    other = _signer(key_id="lab-2")
    (lab.dir / "lab2.pub").write_text(other.public_key_pem())
    code, _, err = run(
        capsys, "trust", "add", "--store", lab.store, "--key-id", "lab-2", "--issuer", "eval-lab",
        "--public-key", str(lab.dir / "lab2.pub"),
        "--fingerprint", spki_fingerprint(other.public_key_pem()),
    )  # fmt: skip
    assert code == 0, err
    code, out, _ = run(capsys, "trust", "list", "--store", lab.store)
    assert code == 0
    rows = {r["key_id"]: r for r in json.loads(out)}
    assert rows["lab-1"]["primitives"] == ["ai_run"]
    assert "primitives" not in rows["lab-2"]


# ----------------------------------------------------------------------------- evaluate


@pytest.fixture
def buyer(capsys, lab):
    """A store with the lab's key scoped to ai_run, an honest report and a policy it meets."""
    assert _add(capsys, lab, "--primitive", "ai_run")[0] == 0
    lab.report = lab.write("report.json", _ai_run(lab.signer))
    lab.policy = lab.write("policy.json", json.dumps(_policy()))
    return lab


def test_evaluate_accepts_a_trusted_report_that_meets_the_policy(capsys, buyer):
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy)
    assert code == 0, err
    decision = json.loads(out)
    assert decision["accepted"] is True and decision["reasons"] == []
    assert decision["report_sha256"] == sha256(Path(buyer.report).read_bytes()).hexdigest()
    assert decision["policy_sha256"] == sha256(Path(buyer.policy).read_bytes()).hexdigest()
    assert MEANING in err
    assert "evaluate verifies under the development profile, without replay checking" in err


def test_evaluate_rejects_a_claim_below_the_threshold(capsys, buyer):
    low = buyer.write("low.json", _ai_run(buyer.signer, value=0.85))
    code, out, err = _evaluate(capsys, buyer, low, buyer.policy)
    assert code == 1
    assert json.loads(out) == {
        "accepted": False,
        "reasons": ["RULE_0_THRESHOLD_NOT_MET"],
        "report_sha256": sha256(Path(low).read_bytes()).hexdigest(),
        "policy_sha256": sha256(Path(buyer.policy).read_bytes()).hexdigest(),
    }
    assert MEANING in err


def test_evaluate_reports_every_failed_check(capsys, buyer):
    old = buyer.write(
        "old.json",
        _ai_run(buyer.signer, value=0.5, issued=datetime.now(timezone.utc) - timedelta(days=60)),
    )
    policy = buyer.write("p2.json", json.dumps(_policy(subject_sha256="c" * 64)))
    code, out, _ = _evaluate(capsys, buyer, old, policy)
    assert code == 1
    assert json.loads(out)["reasons"] == ["TOO_OLD", "SUBJECT_MISMATCH", "RULE_0_THRESHOLD_NOT_MET"]


def test_evaluate_rejects_a_key_the_store_does_not_scope_to_ai_run(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    report = lab.write("report.json", _ai_run(lab.signer))
    policy = lab.write("policy.json", json.dumps(_policy()))
    code, out, err = _evaluate(capsys, lab, report, policy)
    assert code == 1
    assert json.loads(out)["reasons"] == ["NOT_TRUSTED"]
    assert "not accepted: NOT_TRUSTED" in err
    assert "regaudit-fhe verify" in err  # where to find out why


def test_evaluate_rejects_a_report_edited_after_signing(capsys, buyer):
    doc = json.loads(Path(buyer.report).read_text())
    doc["result"]["claims"][0]["value"] = 0.99
    edited = buyer.write("edited.json", json.dumps(doc))
    code, out, _ = _evaluate(capsys, buyer, edited, buyer.policy)
    assert code == 1
    assert json.loads(out)["reasons"] == ["NOT_TRUSTED"]


def test_evaluate_rejects_a_stranger_using_the_enrolled_names(capsys, buyer):
    stranger = _signer()  # same key_id and issuer, different key
    forged = buyer.write("forged.json", _ai_run(stranger, value=0.99))
    code, out, _ = _evaluate(capsys, buyer, forged, buyer.policy)
    assert code == 1
    assert json.loads(out)["reasons"] == ["NOT_TRUSTED"]


def test_evaluate_rejects_a_report_of_another_primitive(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run", "--primitive", "fairness")[0] == 0
    report = lab.write("fairness.json", _fairness(lab.signer))
    policy = lab.write("policy.json", json.dumps(_policy()))
    code, out, _ = _evaluate(capsys, lab, report, policy)
    assert code == 1
    assert json.loads(out)["reasons"] == ["WRONG_PRIMITIVE"]


def test_evaluate_checks_the_audience_only_with_a_verifier_id(capsys, buyer):
    # As in verify under the development profile: without an id the audience is not checked.
    aimed = buyer.write("aimed.json", _ai_run(buyer.signer, audience=["buyer-1"]))
    code, out, err = _evaluate(capsys, buyer, aimed, buyer.policy)
    assert code == 0, err
    code, out, _ = _evaluate(capsys, buyer, aimed, buyer.policy, "--verifier-id", "buyer-2")
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"]
    code, out, err = _evaluate(capsys, buyer, aimed, buyer.policy, "--verifier-id", "buyer-1")
    assert code == 0, err


def test_an_empty_verifier_id_is_a_usage_error(capsys, buyer):
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, "--verifier-id", "")
    assert code == 2
    assert out == ""
    assert "verifier_id" in err


def test_evaluate_notes_issuers_declared_by_trust_migrate(capsys, buyer):
    # A migrated entry a user scoped to ai_run by hand: the issuer name is the operator's statement, and evaluate says
    # so exactly as verify does.
    doc = json.loads(Path(buyer.store).read_text())
    doc["entries"]["lab-1"]["issuer_source"] = "operator-declared"
    declared = buyer.write("declared.json", json.dumps(doc))
    code, out, err = run(
        capsys, "evaluate", "--input", buyer.report, "--trusted-keys", declared, "--policy", buyer.policy
    )  # fmt: skip
    assert code == 0, err
    assert json.loads(out)["accepted"] is True
    assert "stated by a local operator with 'trust migrate'" in err
    code, _, verify_err = run(capsys, "verify", "-i", buyer.report, "--trusted-keys", declared)
    assert code == 0
    assert "stated by a local operator with 'trust migrate'" in verify_err


def test_evaluate_without_store_notices_for_an_enrolled_store(capsys, buyer):
    code, _, err = _evaluate(capsys, buyer, buyer.report, buyer.policy)
    assert code == 0
    assert "trust migrate" not in err and "states no issuer" not in err


def test_evaluate_answers_3_when_verification_is_not_possible(capsys, buyer, monkeypatch):
    from regaudit_fhe.verification import VerificationUnavailable

    def unavailable(*_a, **_k):
        raise VerificationUnavailable("replay store gone")

    # evaluate imports evaluate_evidence when it runs, so patching the module attribute reaches it.
    monkeypatch.setattr("regaudit_fhe.evidence_policy.evaluate_evidence", unavailable)
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy)
    assert code == 3
    assert out == ""
    assert "verification not possible: replay store gone" in err


# ----------------------------------------------------------------------------- evaluate: profile and replay
# These options replace the rule that evaluate verified under the development profile only, without replay checking.
# With --replay-mode record a report is recorded only when the decision accepts it.

REPLAYED = "already recorded in --replay-db"


def _strict(db, *extra: str) -> tuple[str, ...]:
    return (
        "--profile",
        "confidential",
        "--max-age-seconds",
        "3600",
        "--replay-db",
        str(db),
        *extra,
    )


def _broken_record(monkeypatch) -> None:
    from regaudit_fhe.replay import ReplayStateError, SqliteReplayCache

    def broken(self, *_a, **_k):
        raise ReplayStateError("cannot write the replay file")

    monkeypatch.setattr(SqliteReplayCache, "record", broken)


def test_evaluate_with_replay_recording_accepts_a_report_once(capsys, buyer):
    record = _strict(buyer.dir / "replay.db", "--replay-mode", "record")
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 0, err
    assert json.loads(out)["accepted"] is True
    assert "verified under the confidential profile, replay mode record" in err
    assert "evaluate verifies under the development profile" not in err
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 1
    assert json.loads(out)["reasons"] == ["NOT_TRUSTED"]
    assert REPLAYED in err


def test_evaluate_records_a_report_only_when_the_policy_accepts_it(capsys, buyer):
    record = _strict(buyer.dir / "replay.db", "--replay-mode", "record")
    stricter = buyer.write(
        "stricter.json",
        json.dumps(_policy(require=[{**_policy()["require"][0], "threshold": 0.95}])),
    )
    code, out, _ = _evaluate(capsys, buyer, buyer.report, stricter, *record)
    assert code == 1 and json.loads(out)["reasons"] == ["RULE_0_THRESHOLD_NOT_MET"]
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 0, err  # the rejection above did not use the report up
    code, out, err = _evaluate(capsys, buyer, buyer.report, stricter, *record)
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"] and REPLAYED in err


def test_evaluate_with_replay_check_does_not_use_the_report_up(capsys, buyer):
    db = buyer.dir / "replay.db"
    check = _strict(db, "--replay-mode", "check")
    for _ in range(2):
        code, _, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *check)
        assert code == 0, err
    code, _, err = run(
        capsys, "verify", "-i", buyer.report, "--trusted-keys", buyer.store, *_strict(db, "--replay-mode", "record")
    )  # fmt: skip
    assert code == 0, err
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *check)
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"] and REPLAYED in err


def test_evaluate_under_development_can_record_replays(capsys, buyer):
    record = ("--replay-db", str(buyer.dir / "replay.db"), "--replay-mode", "record")
    code, _, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 0, err
    assert "verified under the development profile, replay mode record" in err
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"] and REPLAYED in err


@pytest.mark.parametrize("mode", [None, "off"])
def test_evaluate_refuses_a_replay_db_that_nothing_would_read(capsys, buyer, mode):
    db = buyer.dir / "replay.db"
    extra = ("--replay-db", str(db), *(("--replay-mode", mode) if mode else ()))
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *extra)
    assert code == 2 and out == ""
    assert "replay protection is disabled" in err
    assert not db.exists()


@pytest.mark.parametrize("mode", ["check", "record"])
def test_evaluate_refuses_a_replay_mode_without_a_replay_db(capsys, buyer, mode):
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, "--replay-mode", mode)
    assert code == 2 and out == ""
    assert "--replay-mode requires --replay-db" in err


def test_evaluate_refuses_a_strict_profile_without_its_required_options(capsys, buyer):
    db = str(buyer.dir / "replay.db")
    replay = ("--replay-db", db, "--replay-mode", "record")
    code, out, err = _evaluate(
        capsys, buyer, buyer.report, buyer.policy, "--profile", "confidential", *replay
    )
    assert code == 2 and out == "" and "max_age" in err
    code, out, err = _evaluate(
        capsys, buyer, buyer.report, buyer.policy, "--profile", "confidential", "--max-age-seconds", "3600"
    )  # fmt: skip
    assert code == 2 and out == "" and "replay checking" in err
    code, out, err = _evaluate(
        capsys, buyer, buyer.report, buyer.policy, "--profile", "high-assurance", "--max-age-seconds", "3600", *replay
    )  # fmt: skip
    assert code == 2 and out == "" and "verifier_id" in err


@pytest.mark.parametrize(
    "option",
    [
        ("--profile", "x"),
        ("--replay-mode", "x"),
        *(("--max-age-seconds", v) for v in ("0", "-5", "nan", "abc")),
    ],
)
def test_evaluate_refuses_an_unusable_option_value(capsys, buyer, option):
    with pytest.raises(SystemExit) as exc:
        _evaluate(capsys, buyer, buyer.report, buyer.policy, *option)
    assert exc.value.code == 2


def test_evaluate_applies_max_age_seconds(capsys, buyer):
    old = buyer.write(
        "old.json", _ai_run(buyer.signer, issued=datetime.now(timezone.utc) - timedelta(hours=2))
    )
    code, out, err = _evaluate(capsys, buyer, old, buyer.policy, "--max-age-seconds", "3600")
    assert code == 1 and json.loads(out)["reasons"] == ["NOT_TRUSTED"]
    assert "maximum age 3600 seconds" in err and "is the only age limit" not in err
    code, _, err = _evaluate(capsys, buyer, old, buyer.policy)
    assert code == 0, err  # the policy's max_age_days alone allows it


def test_evaluate_answers_3_for_an_unusable_replay_db(capsys, buyer):
    code, out, err = _evaluate(
        capsys, buyer, buyer.report, buyer.policy, *_strict(buyer.dir, "--replay-mode", "record")
    )
    assert code == 3 and out == ""
    assert "--replay-db" in err


def test_evaluate_answers_3_when_the_replay_store_fails_while_recording(capsys, buyer, monkeypatch):
    _broken_record(monkeypatch)
    record = _strict(buyer.dir / "replay.db", "--replay-mode", "record")
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 3 and out == ""
    assert "verification not possible: the replay store was unavailable" in err


def test_under_development_a_failing_replay_store_is_a_warning_as_in_verify(
    capsys, buyer, monkeypatch
):
    _broken_record(monkeypatch)
    record = ("--replay-db", str(buyer.dir / "replay.db"), "--replay-mode", "record")
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 0 and json.loads(out)["accepted"] is True
    assert "warning: the replay store could not be used" in err
    code, _, _ = run(capsys, "verify", "-i", buyer.report, "--trusted-keys", buyer.store, *record)
    assert code == 0


def test_outside_development_evaluate_refuses_a_store_another_account_could_change(capsys, buyer):
    Path(buyer.store).chmod(0o666)
    record = _strict(buyer.dir / "replay.db", "--replay-mode", "record")
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy, *record)
    assert code == 3 and out == "" and "--trusted-keys" in err
    code, _, err = _evaluate(capsys, buyer, buyer.report, buyer.policy)
    assert code == 0 and "another account could change" in err  # development warns, as before


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        '{"schema": "regaudit-fhe.report.v2", "schema": "regaudit-fhe.report.v2"}',
        "[]",
        '{"schema": "regaudit-fhe.report.v2"}',
    ],
)
def test_evaluate_refuses_a_malformed_report_with_exit_2(capsys, buyer, text):
    bad = buyer.write("bad.json", text)
    code, out, err = _evaluate(capsys, buyer, bad, buyer.policy)
    assert code == 2
    assert out == ""
    assert "malformed report" in err


def test_evaluate_refuses_a_report_over_the_size_limit(capsys, buyer, monkeypatch):
    monkeypatch.setattr("regaudit_fhe.cli.MAX_INPUT_BYTES", 64)
    code, out, err = _evaluate(capsys, buyer, buyer.report, buyer.policy)
    assert code == 2
    assert out == ""
    assert "limit" in err


@pytest.mark.parametrize(
    "policy",
    [
        "{not json",
        json.dumps({**_policy(), "policy_version": 2}),
        json.dumps({**_policy(), "accept_anything": True}),
        json.dumps({**_policy(), "require": []}),
        '{"policy_version": 1, "policy_version": 1, "require": []}',
    ],
)
def test_evaluate_refuses_a_malformed_policy_with_exit_2(capsys, buyer, policy):
    bad = buyer.write("bad_policy.json", policy)
    code, out, err = _evaluate(capsys, buyer, buyer.report, bad)
    assert code == 2
    assert out == ""
    assert "--policy" in err


def test_evaluate_refuses_a_missing_report_or_policy_with_exit_2(capsys, buyer):
    missing = str(buyer.dir / "nope.json")
    code, out, err = _evaluate(capsys, buyer, missing, buyer.policy)
    assert code == 2 and out == "" and "cannot read" in err
    code, out, err = _evaluate(capsys, buyer, buyer.report, missing)
    assert code == 2 and out == "" and "cannot read" in err


@pytest.mark.parametrize("store", [None, "{not json", '{"entries": {}}'])
def test_evaluate_refuses_an_unusable_trust_store_with_exit_3(capsys, buyer, store):
    path = buyer.dir / "other_store.json"
    if store is not None:
        path.write_text(store)
    code, out, err = run(
        capsys, "evaluate", "--input", buyer.report, "--trusted-keys", str(path),
        "--policy", buyer.policy,
    )  # fmt: skip
    assert code == 3
    assert out == ""
    assert "--trusted-keys" in err


def test_evaluate_needs_all_three_files(capsys, buyer):
    for drop in ("--input", "--trusted-keys", "--policy"):
        argv = {"--input": buyer.report, "--trusted-keys": buyer.store, "--policy": buyer.policy}
        del argv[drop]
        with pytest.raises(SystemExit) as exc:
            main(["evaluate", *[x for kv in argv.items() for x in kv]])
        assert exc.value.code == 2
    capsys.readouterr()


# ----------------------------------------------------------------------------- real processes


def test_the_whole_buyer_workflow_runs_on_the_command_line(tmp_path):
    def cli(*args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [sys.executable, "-m", "regaudit_fhe.cli", *args],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=tmp_path,
            check=False,
        )

    s = _signer()
    (tmp_path / "lab.pub").write_text(s.public_key_pem())
    (tmp_path / "report.json").write_text(_ai_run(s))
    (tmp_path / "policy.json").write_text(json.dumps(_policy()))
    (tmp_path / "strict.json").write_text(
        json.dumps(_policy(require=[{**_policy()["require"][0], "threshold": 0.95}]))
    )

    added = cli(
        "trust", "add", "--store", "store.json", "--key-id", "lab-1", "--issuer", "eval-lab",
        "--public-key", "lab.pub", "--fingerprint", spki_fingerprint(s.public_key_pem()),
        "--primitive", "ai_run",
    )  # fmt: skip
    assert added.returncode == 0, added.stderr
    verified = cli("verify", "-i", "report.json", "--trusted-keys", "store.json")
    assert verified.returncode == 0, verified.stderr
    accepted = cli(
        "evaluate", "-i", "report.json", "--trusted-keys", "store.json", "--policy", "policy.json"
    )
    assert accepted.returncode == 0, accepted.stderr
    assert json.loads(accepted.stdout)["accepted"] is True
    rejected = cli(
        "evaluate", "-i", "report.json", "--trusted-keys", "store.json", "--policy", "strict.json"
    )
    assert rejected.returncode == 1
    assert json.loads(rejected.stdout)["reasons"] == ["RULE_0_THRESHOLD_NOT_MET"]
