"""``trust scope``: change which primitives an enrolled key is trusted for.

``trust add`` never replaces an enrolled entry, so before this command the only way to scope an enrolled key to
``ai_run`` (or to take a primitive away) was to edit the file by hand or build a new store. ``trust scope`` is a local
verifier policy change like ``retire`` and ``revoke``: locked, validated, atomic, with a ``.prev`` backup, the file's
mode kept, and the same notice. It changes only the ``primitives`` member of one active entry, and only after the
operator restates the key's fingerprint, because widening a scope trusts the key for more than before.

0  changed | 2 refused, nothing written | 3 the store is unusable. Synthetic keys only.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pytest

import regaudit_fhe as rf
import regaudit_fhe._trust_lifecycle as lc
from regaudit_fhe._keys import spki_fingerprint
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.cli import main
from regaudit_fhe.trust import TrustStore

NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=timezone.utc)
NOTICE = "LOCAL VERIFIER POLICY CHANGE"


def _signer(key_id: str = "lab-1", issuer: str = "eval-lab") -> rf.Signer:
    return rf.Signer.generate(issuer=issuer, key_id=key_id)


def _ai_run(signer) -> str:
    env = ai_run_envelope(
        signer=signer,
        deployment_id="lab-ci",
        issued_at=datetime.now(timezone.utc) - timedelta(minutes=1),
        subject={"name": "model-x", "sha256": "a" * 64},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": "b" * 64}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": 0.93,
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


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


@pytest.fixture
def lab(tmp_path: Path):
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
            return str(path)

    return Lab()


def _add(capsys, lab, *extra: str):
    return run(
        capsys, "trust", "add", "--store", lab.store, "--key-id", "lab-1", "--issuer", "eval-lab",
        "--public-key", lab.public_key, "--fingerprint", lab.fingerprint, *extra,
    )  # fmt: skip


def _scope(capsys, lab, *extra: str, fingerprint: str | None = None, key_id: str = "lab-1"):
    return run(
        capsys, "trust", "scope", "--store", lab.store, "--key-id", key_id,
        "--fingerprint", fingerprint or lab.fingerprint, *extra,
    )  # fmt: skip


def _verify(capsys, lab, report: str) -> tuple[int, dict]:
    code, out, _ = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    return code, json.loads(out)


def _entry(lab) -> dict:
    return json.loads(Path(lab.store).read_text())["entries"]["lab-1"]


def _sha(path: str | Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


# ----------------------------------------------------------------------------- what the command changes


def test_scoping_an_enrolled_key_to_ai_run_lets_verify_accept_an_ai_run_report(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    report = lab.write("report.json", _ai_run(lab.signer))
    code, verdict = _verify(capsys, lab, report)
    assert code == 1 and verdict["reason"] == "PRIMITIVE_NOT_ALLOWED"
    old = Path(lab.store).read_bytes()
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run", "--primitive", "fairness")
    assert code == 0, err
    result = json.loads(out)
    assert result["key_id"] == "lab-1"
    assert result["before"] == {"primitives": None}
    assert result["after"] == {"primitives": ["ai_run", "fairness"]}
    assert result["issuer_authorized"] is False and result["scope"] == NOTICE
    assert NOTICE in err
    assert _entry(lab)["primitives"] == ["ai_run", "fairness"]
    assert Path(lab.store + ".prev").read_bytes() == old
    assert _verify(capsys, lab, report)[0] == 0
    fairness = lab.write("fairness.json", _fairness(lab.signer))
    assert _verify(capsys, lab, fairness)[0] == 0


def test_narrowing_a_scope_refuses_the_primitive_taken_away(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run", "--primitive", "fairness")[0] == 0
    fairness = lab.write("fairness.json", _fairness(lab.signer))
    assert _verify(capsys, lab, fairness)[0] == 0
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run")
    assert code == 0, err
    assert json.loads(out)["after"] == {"primitives": ["ai_run"]}
    code, verdict = _verify(capsys, lab, fairness)
    assert code == 1 and verdict["reason"] == "PRIMITIVE_NOT_ALLOWED"
    ai_run = lab.write("report.json", _ai_run(lab.signer))
    assert _verify(capsys, lab, ai_run)[0] == 0


def test_all_audit_primitives_removes_the_list(capsys, lab):
    assert _add(capsys, lab, "--primitive", "ai_run")[0] == 0
    code, out, err = _scope(capsys, lab, "--all-audit-primitives")
    assert code == 0, err
    assert json.loads(out)["after"] == {"primitives": None}
    assert "primitives" not in _entry(lab)
    code, verdict = _verify(capsys, lab, lab.write("report.json", _ai_run(lab.signer)))
    assert code == 1 and verdict["reason"] == "PRIMITIVE_NOT_ALLOWED"
    fairness = lab.write("fairness.json", _fairness(lab.signer))
    assert _verify(capsys, lab, fairness)[0] == 0


def test_trust_list_shows_the_new_scope(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    assert _scope(capsys, lab, "--primitive", "ai_run")[0] == 0
    code, out, _ = run(capsys, "trust", "list", "--store", lab.store)
    assert code == 0 and json.loads(out)[0]["primitives"] == ["ai_run"]


def test_only_the_primitives_member_of_that_entry_changes(tmp_path):
    a, b = _signer("a-1", "acme"), _signer("b-1", "acme")
    path = tmp_path / "store.json"
    doc = {
        "as_of": "2026-12-01T00:00:00Z",
        "entries": {
            "a-1": {
                "issuer": "acme",
                "public_key_pem": a.public_key_pem(),
                "status": "active",
                "issuer_source": "operator-declared",
                "deployments": ["prod"],
            },
            "b-1": {"issuer": "acme", "public_key_pem": b.public_key_pem(), "status": "active"},
        },
    }
    path.write_text(json.dumps(doc, indent=2) + "\n")
    out = lc.scope(
        str(path),
        "a-1",
        primitives=("ai_run",),
        fingerprint=spki_fingerprint(a.public_key_pem()),
        now=NOW,
    )
    after = json.loads(path.read_text())
    expected = json.loads(json.dumps(doc))
    expected["entries"]["a-1"]["primitives"] = ["ai_run"]
    assert after == expected  # as_of, issuer_source, deployments and the other entry are untouched
    assert out["as_of"] == "2026-12-01T00:00:00Z"
    assert out["store_sha256"] == _sha(path)
    TrustStore.from_json(str(path))  # still a valid store


def test_a_store_without_as_of_gets_none(tmp_path):
    a = _signer("a-1", "acme")
    path = tmp_path / "store.json"
    entry = {"issuer": "acme", "public_key_pem": a.public_key_pem(), "status": "active"}
    path.write_text(json.dumps({"entries": {"a-1": entry}}))
    out = lc.scope(
        str(path),
        "a-1",
        primitives=("fairness",),
        fingerprint=spki_fingerprint(a.public_key_pem()),
        now=NOW,
    )
    assert "as_of" not in json.loads(path.read_text()) and out["as_of"] is None


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_the_mode_of_the_store_is_kept(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    os.chmod(lab.store, 0o640)
    assert _scope(capsys, lab, "--primitive", "ai_run")[0] == 0
    assert (os.stat(lab.store).st_mode & 0o777) == 0o640
    assert (os.stat(lab.store + ".prev").st_mode & 0o777) == 0o640


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_a_store_in_a_directory_others_can_write_is_not_rescoped(capsys, tmp_path):
    """As for retire and revoke: a key planted there would be kept by the edit and look reviewed."""
    s = _signer()
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    store = box / "store.json"
    entry = {"issuer": "eval-lab", "public_key_pem": s.public_key_pem(), "status": "active"}
    store.write_text(json.dumps({"entries": {"lab-1": entry}}))
    os.chmod(box, 0o777)  # noqa: S103 - the point of the test
    try:
        before = _sha(store)
        code, out, err = run(
            capsys, "trust", "scope", "--store", str(store), "--key-id", "lab-1",
            "--fingerprint", spki_fingerprint(s.public_key_pem()), "--primitive", "ai_run",
        )  # fmt: skip
    finally:
        os.chmod(box, 0o700)
    assert code == 2 and out == ""
    assert "another account could have changed" in err and "nothing written" in err
    assert _sha(store) == before and not (box / "store.json.prev").exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
def test_a_store_whose_only_problem_is_its_mode_is_edited_and_keeps_it(capsys, lab):
    """As for retire and revoke: the mode is kept, so a strict profile keeps refusing the store."""
    assert _add(capsys, lab)[0] == 0
    os.chmod(lab.store, 0o666)  # noqa: S103 - the point of the test
    code, _, err = _scope(capsys, lab, "--primitive", "ai_run")
    assert code == 0, err
    assert (os.stat(lab.store).st_mode & 0o777) == 0o666
    report = lab.write("report.json", _ai_run(lab.signer))
    code, _, err = run(
        capsys, "verify", "-i", report, "--trusted-keys", lab.store, "--profile", "confidential",
        "--max-age-seconds", "3600", "--replay-db", str(lab.dir / "r.db"), "--replay-mode", "record",
    )  # fmt: skip
    assert code == 3 and "--trusted-keys" in err


# ----------------------------------------------------------------------------- refusals: exit 2, nothing written


def _unchanged(lab, before: str) -> None:
    assert _sha(lab.store) == before
    assert not Path(lab.store + ".prev").exists()


def test_a_wrong_fingerprint_is_refused(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    before = _sha(lab.store)
    other = spki_fingerprint(_signer().public_key_pem())
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run", fingerprint=other)
    assert code == 2 and out == ""
    assert "fingerprint" in err and "nothing written" in err
    _unchanged(lab, before)


def test_the_fingerprint_may_be_given_in_upper_case(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    code, _, err = _scope(capsys, lab, "--primitive", "ai_run", fingerprint=lab.fingerprint.upper())
    assert code == 0, err


def test_an_unknown_key_id_is_refused(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    before = _sha(lab.store)
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run", key_id="nope")
    assert code == 2 and out == "" and "not in the trust store" in err
    _unchanged(lab, before)


@pytest.mark.parametrize("command", [("retire",), ("revoke",)])
def test_only_an_active_key_can_be_rescoped(capsys, lab, command):
    assert _add(capsys, lab)[0] == 0
    assert run(capsys, "trust", *command, "--store", lab.store, "--key-id", "lab-1")[0] == 0
    os.unlink(lab.store + ".prev")
    before = _sha(lab.store)
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run")
    assert code == 2 and out == "" and "only an active key" in err
    _unchanged(lab, before)


@pytest.mark.parametrize(
    ("enrolled", "again"),
    [((), ("--all-audit-primitives",)), (("--primitive", "ai_run"), ("--primitive", "ai_run"))],
)
def test_the_scope_it_already_has_is_refused(capsys, lab, enrolled, again):
    assert _add(capsys, lab, *enrolled)[0] == 0
    before = _sha(lab.store)
    code, out, err = _scope(capsys, lab, *again)
    assert code == 2 and out == "" and "already has this scope" in err
    _unchanged(lab, before)


def test_a_primitive_named_twice_is_refused(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    before = _sha(lab.store)
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run", "--primitive", "ai_run")
    assert code == 2 and out == "" and "more than once" in err
    _unchanged(lab, before)


@pytest.mark.parametrize(
    "extra",
    [
        (),  # neither
        ("--primitive", "ai_run", "--all-audit-primitives"),  # both
        ("--primitive", "accuracy"),  # not a primitive
    ],
)
def test_the_new_scope_must_be_stated_once(capsys, lab, extra):
    assert _add(capsys, lab)[0] == 0
    before = _sha(lab.store)
    with pytest.raises(SystemExit) as exc:
        _scope(capsys, lab, *extra)
    assert exc.value.code == 2
    _unchanged(lab, before)


def test_the_fingerprint_is_required(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    with pytest.raises(SystemExit) as exc:
        main(["trust", "scope", "--store", lab.store, "--key-id", "lab-1", "--primitive", "ai_run"])
    assert exc.value.code == 2


# ----------------------------------------------------------------------------- unusable stores: exit 3


def test_a_missing_store_answers_3(capsys, lab):
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run")
    assert code == 3 and out == "" and "--store" in err
    assert not Path(lab.store).exists()


def test_a_legacy_store_is_not_edited(capsys, lab):
    Path(lab.store).write_text(json.dumps({"keys": {"lab-1": lab.signer.public_key_pem()}}))
    before = _sha(lab.store)
    code, out, err = _scope(capsys, lab, "--primitive", "ai_run")
    assert code == 3 and out == "" and "entries" in err
    _unchanged(lab, before)


# ----------------------------------------------------------------------------- what trust add and verify say now


def test_trust_add_on_an_enrolled_key_with_another_scope_points_to_trust_scope(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    code, _, err = _add(capsys, lab, "--primitive", "ai_run")
    assert code == 2 and "already enrolled" in err
    assert "trust scope" in err


def test_the_primitive_refusal_points_to_trust_scope(capsys, lab):
    assert _add(capsys, lab)[0] == 0
    report = lab.write("report.json", _ai_run(lab.signer))
    code, _, err = run(capsys, "verify", "-i", report, "--trusted-keys", lab.store)
    assert code == 1
    assert "trust scope" in err and "--primitive ai_run" in err
    assert "use a new store" not in err


# ----------------------------------------------------------------------------- real processes


def test_scoping_a_key_runs_on_the_command_line(tmp_path):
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
    fingerprint = spki_fingerprint(s.public_key_pem())
    (tmp_path / "lab.pub").write_text(s.public_key_pem())
    (tmp_path / "report.json").write_text(_ai_run(s))
    added = cli(
        "trust", "add", "--store", "store.json", "--key-id", "lab-1", "--issuer", "eval-lab",
        "--public-key", "lab.pub", "--fingerprint", fingerprint,
    )  # fmt: skip
    assert added.returncode == 0, added.stderr
    assert cli("verify", "-i", "report.json", "--trusted-keys", "store.json").returncode == 1
    scoped = cli(
        "trust", "scope", "--store", "store.json", "--key-id", "lab-1", "--fingerprint", fingerprint,
        "--primitive", "ai_run",
    )  # fmt: skip
    assert scoped.returncode == 0, scoped.stderr
    assert NOTICE in scoped.stderr
    verified = cli("verify", "-i", "report.json", "--trusted-keys", "store.json")
    assert verified.returncode == 0, verified.stderr
