"""Smaller hardening steps. Each test states the behaviour that was wrong or missing before."""

from __future__ import annotations

import asyncio
import base64
import copy
import errno
import hashlib
import json
import logging
import os
import socket
import stat
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

import regaudit_fhe as rf
from regaudit_fhe import _storage_policy, _store_write, cli, reports
from regaudit_fhe._signing_key import read_private_file
from regaudit_fhe._trust_lifecycle import migrate
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.replay import ReplayStateError, SqliteReplayCache, migrate_replay_file
from regaudit_fhe.report_v2 import envelope_v2, parse_envelope, parse_envelope_strict
from regaudit_fhe.trust import TrustStore, TrustStoreError
from regaudit_fhe.verification import VerificationPolicy, verify

posix = pytest.mark.skipif(
    not sys.platform.startswith(("linux", "darwin")), reason="POSIX permission bits and flock"
)
NOW = datetime.now(timezone.utc)
DAY = timedelta(days=1)
PLAIN = rf.audit_drift([0.2, 0.3, 0.5], [0.25, 0.25, 0.5])


def _signer(key_id: str = "k-1") -> rf.Signer:
    return rf.Signer.generate(issuer="acme", key_id=key_id)


def _entry(signer: rf.Signer, **more: Any) -> dict[str, Any]:
    return {
        "issuer": "acme",
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        **more,
    }


def _store(signer: rf.Signer, **more: Any) -> TrustStore:
    return TrustStore.from_dict({"entries": {signer.key_id: _entry(signer, **more)}})


def _v1(signer: rf.Signer, **changes: Any) -> dict[str, Any]:
    """A v1 report whose signer really signed ``changes``."""
    data = json.loads(rf.envelope("drift", PLAIN, signer=signer).to_json())
    data.update(changes)
    body = reports.canonical_json(reports.AuditEnvelope.from_dict(data).signed_body())
    data["receipt"]["sha256"] = hashlib.sha256(body).hexdigest()
    data["receipt"]["signature_b64"] = base64.b64encode(signer.sign(body)).decode()
    return data


def _private(tmp_path: Path) -> Path:
    box = tmp_path / "box"
    box.mkdir(mode=0o700)
    return box


# ---- where files may live ----------------------------------------------------------------------------------------


@posix
def test_the_owner_of_the_root_directory_is_checked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _private(tmp_path)
    assert _storage_policy.directory_problem(str(box)) is None
    real = os.lstat

    def lstat(path: Any, *args: Any, **kwargs: Any) -> os.stat_result:
        info = real(path, *args, **kwargs)
        if path != "/":
            return info
        fields = list(info[:10])
        fields[4] = 4242
        return os.stat_result(fields)

    monkeypatch.setattr(os, "lstat", lstat)
    assert "'/' belongs to another account" in str(_storage_policy.directory_problem(str(box)))


@posix
@pytest.mark.parametrize(
    ("answer", "words"), [(True, "ignores file ownership"), (None, "cannot find out")]
)
def test_a_volume_that_ignores_owners_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, answer: bool | None, words: str
) -> None:
    box = _private(tmp_path)
    monkeypatch.setattr(
        _storage_policy, "_ignores_ownership", lambda path: answer if path == str(box) else False
    )
    assert words in str(_storage_policy.directory_problem(str(box)))


@posix
def test_an_ordinary_volume_is_not_said_to_ignore_owners() -> None:
    assert _storage_policy._ignores_ownership("/") is False


@posix
@pytest.mark.parametrize("how", ["mode", "second name"])
def test_a_refusal_says_that_correcting_the_mode_is_not_enough(tmp_path: Path, how: str) -> None:
    store = _private(tmp_path) / "store.json"
    signer = _signer()
    store.write_text(json.dumps({"entries": {"k-1": _entry(signer)}}))
    store.chmod(0o666 if how == "mode" else 0o600)
    if how == "second name":
        os.link(store, store.with_name("other.json"))
    with pytest.raises(TrustStoreError, match="put a new copy in its place"):
        TrustStore.from_json(store, private_storage=True)
    guide = Path(__file__).parents[1] / "docs" / "DEPLOYMENT.md"
    assert "## Replacing a file that others could change" in guide.read_text(encoding="utf-8")


@posix
@pytest.mark.parametrize("profile", ["confidential", "development"])
def test_evaluate_checks_who_could_change_the_policy_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str], profile: str
) -> None:
    box, signer = _private(tmp_path), _signer()
    report = ai_run_envelope(
        signer=signer,
        deployment_id="d",
        audience=["buyer"],
        subject={"name": "m", "sha256": "a" * 64},
        inputs=[{"role": "evaluation_dataset", "name": "test-set", "sha256": "b" * 64}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": 0.9,
                "unit": "fraction",
                "method": "m",
                "dataset": "test-set",
            }
        ],
    )
    files = {
        "report.json": report.to_json(),
        "store.json": json.dumps({"entries": {"k-1": _entry(signer, primitives=["ai_run"])}}),
        "policy.json": json.dumps(
            {
                "policy_version": 1,
                "require": [
                    {
                        "kind": "evaluation_metric",
                        "metric": "accuracy",
                        "comparison": ">=",
                        "threshold": 0.8,
                        "unit": "fraction",
                    }
                ],
            }
        ),
    }
    for name, text in files.items():
        (box / name).write_text(text)
        (box / name).chmod(0o600)
    argv = ["evaluate", "--input", str(box / "report.json"), "--policy", str(box / "policy.json")]
    argv += ["--trusted-keys", str(box / "store.json"), "--profile", profile]
    argv += ["--verifier-id", "buyer", "--max-age-seconds", "3600"]
    if profile != "development":
        argv += ["--replay-db", str(box / "replay.db"), "--replay-mode", "check"]
    assert cli.main(argv) == 0, capsys.readouterr().err
    assert "could change --policy" not in capsys.readouterr().err
    (box / "policy.json").chmod(0o666)
    code, err = cli.main(argv), capsys.readouterr().err
    if profile == "development":
        assert code == 0 and "warning: another account could change --policy" in err
    else:
        assert code == 2 and "lets group or others write it" in err


@posix
def test_a_signing_key_that_others_could_read_must_be_replaced(tmp_path: Path) -> None:
    key = _private(tmp_path) / "key.pem"
    key.write_text("x")
    key.chmod(0o644)
    with pytest.raises(OSError, match="make a new one"):
        read_private_file(str(key), private_storage=True)


@posix
def test_a_signing_key_on_a_volume_that_ignores_owners_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = _private(tmp_path) / "key.pem"
    key.write_text("x")
    key.chmod(0o600)
    assert read_private_file(str(key), private_storage=True) == b"x"
    monkeypatch.setattr(_storage_policy, "_ignores_ownership", lambda path: True)
    with pytest.raises(OSError, match="ignores file ownership"):
        read_private_file(str(key), private_storage=True)


# ---- trust store edits -------------------------------------------------------------------------------------------


def _legacy_store(box: Path, mode: int) -> Path:
    old = box / "old.json"
    old.write_text(json.dumps({"k-1": _signer().public_key_pem()}))
    old.chmod(mode)
    return old


@posix
def test_migrate_never_changes_the_mode_of_another_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    box = _private(tmp_path)
    old, new, secret = _legacy_store(box, 0o644), box / "new.json", box / "secret"
    secret.write_text("private")
    secret.chmod(0o600)
    real = os.chmod

    def swap(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
        os.unlink(new)
        os.symlink(secret, new)
        real(path, mode, *args, **kwargs)

    monkeypatch.setattr(os, "chmod", swap)
    migrate(str(old), str(new), {"k-1": "acme"}, now=NOW)
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600
    assert stat.S_IMODE(os.lstat(new).st_mode) == 0o644


@posix
def test_migrate_says_that_others_could_have_changed_the_source(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    box = _private(tmp_path)
    argv = ["trust", "migrate", "--source", str(_legacy_store(box, 0o666))]
    argv += ["--target", str(box / "new.json"), "--issuer", "k-1=acme"]
    assert cli.main(argv) == 0
    out = capsys.readouterr()
    assert "another account could have changed the source" in out.err
    assert "lets group or others write it" in json.loads(out.out)["source_storage_problem"]
    assert stat.S_IMODE((box / "new.json").stat().st_mode) == 0o644


@posix
def test_an_edit_does_not_wait_forever_for_a_lock_that_someone_holds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import fcntl

    box, signer = _private(tmp_path), _signer()
    store = box / "store.json"
    store.write_text(json.dumps({"entries": {"k-1": _entry(signer)}}))
    store.chmod(0o600)
    monkeypatch.setattr(_store_write, "LOCK_WAIT_S", 0.3, raising=False)
    held = os.open(box, os.O_RDONLY)
    fcntl.flock(held, fcntl.LOCK_EX)
    codes: list[int] = []
    argv = ["trust", "revoke", "--store", str(store), "--key-id", "k-1"]
    worker = threading.Thread(target=lambda: codes.append(cli.main(argv)), daemon=True)
    try:
        worker.start()
        worker.join(15)
    finally:
        os.close(held)
    assert codes and codes[0] != 0 and "has held the lock" in capsys.readouterr().err
    assert json.loads(store.read_text())["entries"]["k-1"]["status"] == "active"
    assert cli.main(argv) == 0


def test_the_older_key_mapping_leaves_out_keys_that_are_not_active() -> None:
    signers = [_signer(f"k-{i}") for i in range(4)]
    at = (NOW - DAY).isoformat()
    store = TrustStore.from_dict(
        {
            "entries": {
                "k-0": _entry(signers[0]),
                "k-1": _entry(signers[1], status="retired", retired_at=at),
                "k-2": _entry(signers[2], status="compromised"),
                "k-3": _entry(signers[3], status="compromised", compromised_from=at),
            }
        }
    )
    assert list(store.as_legacy_dict()) == ["k-0"]
    env = rf.envelope("drift", PLAIN, signer=signers[2])
    assert not rf.verify_receipt(env, trusted_keys=store.as_legacy_dict())
    assert list(_store(signers[0], parameter_set_pin="a" * 64).as_legacy_dict()) == []


# ---- replay store ------------------------------------------------------------------------------------------------


def test_one_key_cannot_fill_the_replay_store_for_the_others(tmp_path: Path) -> None:
    cache = SqliteReplayCache(tmp_path / "replay.db", capacity=20)
    for i in range(18):
        assert cache.record("greedy", str(i), now=NOW, retain=DAY)
    with pytest.raises(ReplayStateError, match="kept for other keys"):
        cache.record("greedy", "one more", now=NOW, retain=DAY)
    assert cache.record("greedy", "3", now=NOW, retain=DAY) is False  # still detected
    assert cache.record("other", "1", now=NOW, retain=DAY)
    assert cache.record("other", "2", now=NOW, retain=DAY)
    with pytest.raises(ReplayStateError, match="full"):
        cache.record("other", "3", now=NOW, retain=DAY)


def test_a_signal_handler_cannot_migrate_in_the_middle_of_a_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Migration opens and closes the file, and that would drop the lock of the record in progress."""
    path = tmp_path / "replay.db"
    cache = SqliteReplayCache(path)
    real, refused = SqliteReplayCache._connect, []

    def interrupted(self: SqliteReplayCache, *args: Any, **kwargs: Any) -> Any:
        with pytest.raises(ReplayStateError, match="already using a replay file"):
            migrate_replay_file(path, now=NOW, previous_policy_unknown=True)
        refused.append(True)
        return real(self, *args, **kwargs)

    monkeypatch.setattr(SqliteReplayCache, "_connect", interrupted)
    assert cache.record("k", "1", now=NOW, retain=DAY)
    assert refused


# ---- verification ------------------------------------------------------------------------------------------------


def test_the_timestamp_verifier_is_not_called_for_a_refused_report_or_without_end() -> None:
    signer, calls = _signer(), []

    def verifier(digest: bytes, token: bytes) -> None:
        calls.append(token)

    policy = VerificationPolicy(trust_store=_store(signer), timestamp_verifier=verifier)
    env = envelope_v2("drift", PLAIN, signer=signer, deployment_id="d")
    data = env.to_dict()
    token = {"issuer": "tsa", "token_b64": "AAAA", "issued_at": NOW.isoformat()}
    data["timestamps"] = [token] * 1000
    many = verify(parse_envelope_strict(data), policy)
    assert calls == [] and many.timestamp_status == "FAILED" and not many.accepted
    data["timestamps"] = data["timestamps"][:3]
    assert not verify(parse_envelope_strict(data), policy).accepted
    assert len(calls) == 3
    calls.clear()
    data["result"] = {**data["result"], "extra": 1}
    assert not verify(parse_envelope_strict(data), policy).accepted
    assert calls == []


def test_a_v1_report_may_not_name_a_made_up_primitive() -> None:
    signer = _signer()
    policy = VerificationPolicy(trust_store=_store(signer))
    assert verify(parse_envelope(_v1(signer)), policy).accepted
    for name in ("certified-by-regulator", "ai_run"):
        env = parse_envelope(_v1(signer, primitive=name))
        refused = verify(env, policy)
        assert not refused.accepted and "PRIMITIVE_NOT_ALLOWED" in refused.blocking_reasons
        outcome = rf.verify_envelope(env, trust_store=_store(signer))
        assert outcome.trust_status == "INVALID"


def test_a_later_date_does_not_get_a_report_past_the_start_date_of_its_key() -> None:
    signer = _signer()
    store = _store(signer, not_before=(NOW + DAY).isoformat())
    env = parse_envelope(_v1(signer, issued_at=(NOW + 2 * DAY).isoformat()))
    refused = verify(env, VerificationPolicy(trust_store=store))
    assert not refused.accepted and "REPORT_FROM_FUTURE" in refused.blocking_reasons
    assert rf.verify_envelope(env, trust_store=store).trust_status == "INVALID"
    started = _store(signer, not_before=(NOW - DAY).isoformat())
    today = parse_envelope(_v1(signer))
    assert verify(today, VerificationPolicy(trust_store=started)).accepted
    assert rf.verify_envelope(today, trust_store=started).trust_status == "TRUSTED"


def test_a_changed_algorithm_name_in_a_v1_receipt_is_refused() -> None:
    signer = _signer()
    data = _v1(signer)
    data["receipt"]["signature_alg"] = "none"
    refused = verify(parse_envelope(data), VerificationPolicy(trust_store=_store(signer)))
    assert not refused.accepted and "MALFORMED_ENVELOPE" in refused.blocking_reasons


@pytest.mark.parametrize("where", ["top", "receipt"])
def test_members_that_nothing_reads_in_a_v1_report_are_mentioned(
    tmp_path: Path, where: str
) -> None:
    signer = _signer()
    policy = VerificationPolicy(trust_store=_store(signer))
    data = _v1(signer)
    assert "UNSIGNED_MEMBERS_IGNORED" not in verify(parse_envelope(data), policy).reasons
    changed = copy.deepcopy(data)
    (changed if where == "top" else changed["receipt"])["approved_by"] = "the regulator"
    result = verify(parse_envelope(changed), policy)
    assert result.accepted and "UNSIGNED_MEMBERS_IGNORED" in result.reasons
    strict = VerificationPolicy(
        profile="confidential",
        trust_store=_store(signer),
        max_age=DAY,
        verifier_id="v",
        replay_mode="check",
        replay_cache=SqliteReplayCache(_private(tmp_path) / "replay.db"),
        allow_legacy_v1=True,
    )
    refused = verify(parse_envelope(changed), strict)
    assert not refused.accepted and "MALFORMED_ENVELOPE" in refused.blocking_reasons


def test_the_older_function_notices_that_a_required_timestamp_is_missing() -> None:
    signer = _signer()
    env = rf.envelope("drift", PLAIN, signer=signer)
    out = rf.verify_envelope(env, trust_store=_store(signer), require_verified_timestamp=True)
    assert out.timestamp_status == "ABSENT" and out.trust_status == "INVALID" and not out.valid
    with pytest.raises(rf.trust.TimestampUnverified):
        rf.verify_envelope_or_raise(
            env, trust_store=_store(signer), require_verified_timestamp=True
        )
    assert rf.verify_envelope(env, trust_store=_store(signer)).trust_status == "TRUSTED"


# ---- command line ------------------------------------------------------------------------------------------------


def test_verify_refuses_revocation_files_that_it_would_not_read(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    report = tmp_path / "report.json"
    report.write_text(json.dumps(_v1(_signer())))
    argv = ["verify", "--input", str(report), "--allow-self-signed"]
    assert cli.main([*argv, "--revocation-state", str(tmp_path / "state")]) == 2
    assert "revocation would not be checked" in capsys.readouterr().err


# ---- HTTP server -------------------------------------------------------------------------------------------------


@pytest.fixture
def server() -> Any:
    pytest.importorskip("fastapi")
    from regaudit_fhe import server as module

    return module


def test_the_server_does_not_start_with_a_replay_file_it_would_not_use(
    server: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("REGAUDIT_FHE_API_KEYS", "k:admin")
    monkeypatch.setenv("REGAUDIT_FHE_REPLAY_DB", str(tmp_path / "replay.db"))
    monkeypatch.delenv("REGAUDIT_FHE_REPLAY_MODE", raising=False)
    with pytest.raises(rf.verification.PolicyError, match="REGAUDIT_FHE_REPLAY_MODE"):
        server.load_config_from_env()
    assert not (tmp_path / "replay.db").exists()


def test_the_client_address_is_not_taken_from_a_header(server: Any) -> None:
    assert server.uvicorn_options_from_env()["proxy_headers"] is False


def test_log_lines_are_plain_ascii(server: Any) -> None:
    text = "a\u202eb\x7f\x1b[2J\u200b\u0085\u2028é"
    record = logging.LogRecord("n", logging.INFO, "f", 1, "m", None, None)
    record.path = text
    line = server._JSONFormatter().format(record)
    assert line.isascii() and line.isprintable()
    assert json.loads(line)["path"] == text


@pytest.mark.parametrize(
    ("sent", "kept"),
    [("abc-1.2:3/4+5=6@x", True), ("Z" * 128, True), ("Z" * 129, False), ('a"b', False), ("a b", False)],
)  # fmt: skip
def test_only_a_short_plain_request_id_is_taken_over(server: Any, sent: str, kept: bool) -> None:
    from ._asgi import client_for

    app = server.build_app(
        config=server.ServerConfig(
            api_keys={},
            dev_mode=True,
            max_body_bytes=10_000,
            rate_limit_per_min=60,
            request_timeout_s=5.0,
            cors_origins=(),
        )
    )
    answer = client_for(app).get("/healthz", headers={"x-request-id": sent}).headers["x-request-id"]
    assert (answer == sent) is kept and len(answer) <= 128


def test_a_raised_body_limit_does_not_apply_to_reports(server: Any) -> None:
    from ._asgi import client_for

    app = server.build_app(
        config=server.ServerConfig(
            api_keys={"key": frozenset({"admin"})},
            dev_mode=False,
            max_body_bytes=16 << 20,
            rate_limit_per_min=60,
            request_timeout_s=30.0,
            cors_origins=(),
            trust_store=_store(_signer()),
        )
    )
    body = b'{"envelope": [' + b" " * (5 << 20) + b"]}"
    auth = {"authorization": "Bearer key", "content-type": "application/json"}
    assert client_for(app).post("/v1/verify", content=body, headers=auth).status_code == 413


def test_a_client_that_does_not_read_its_answer_is_disconnected(
    server: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    uvicorn = pytest.importorskip("uvicorn")
    monkeypatch.setattr(server, "WRITE_STALL_S", 0.5, raising=False)

    async def app(scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return
        await send({"type": "http.response.start", "status": 200, "headers": []})
        for _ in range(200):
            await send({"type": "http.response.body", "body": b"x" * (1 << 16), "more_body": True})
        await send({"type": "http.response.body", "body": b""})

    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    running = uvicorn.Server(
        uvicorn.Config(
            app, http=server.header_deadline_protocol(0), log_level="error", lifespan="off"
        )
    )
    thread = threading.Thread(
        target=lambda: asyncio.run(running.serve(sockets=[listener])), daemon=True
    )
    thread.start()
    try:
        end = time.monotonic() + 20
        while not running.started and time.monotonic() < end:
            time.sleep(0.02)

        def total(pause: float) -> int:
            with socket.create_connection(listener.getsockname()[:2], 10) as client:
                client.sendall(b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                time.sleep(pause)
                got = 0
                try:
                    while chunk := client.recv(1 << 20):
                        got += len(chunk)
                except OSError as exc:
                    assert exc.errno in (errno.ECONNRESET, errno.EPIPE)
                return got

        whole = 200 * (1 << 16)
        assert total(0) > whole
        assert total(4) < whole
    finally:
        running.should_exit = True
        thread.join(20)
