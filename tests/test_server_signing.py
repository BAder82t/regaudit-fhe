"""The HTTP server signing with a configured key: identity, permission, startup refusals, and no fallback key.

Synthetic keys and values only.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import os
import subprocess
import sys
import threading
import time
import traceback
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("httpx")

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient

import regaudit_fhe as rf
from regaudit_fhe import _server_signing, _storage_policy, cli
from regaudit_fhe._key_file import encrypted_pkcs8_pem
from regaudit_fhe.replay import SqliteReplayCache
from regaudit_fhe.reports import CallableKeyProvider, commitments_for
from regaudit_fhe.server import ServerConfig, build_app, load_config_from_env
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.trusted import verify_trusted
from regaudit_fhe.verification import PolicyError, VerificationPolicy

DRIFT = {"p": [0.2, 0.3, 0.5], "q": [0.25, 0.25, 0.5]}
PASSPHRASE = b"correct horse battery staple 7391"
KEYS = {
    "both": frozenset({"audit:run", "audit:sign"}),
    "run": frozenset({"audit:run"}),
    "sign": frozenset({"audit:sign"}),
    "admin": frozenset({"admin"}),
    "admin-sign": frozenset({"admin", "audit:sign"}),
}
SETTINGS = (
    "REGAUDIT_FHE_SIGNING_KEY",
    "REGAUDIT_FHE_SIGNING_KEY_ID",
    "REGAUDIT_FHE_SIGNING_ISSUER",
    "REGAUDIT_FHE_SIGNING_DEPLOYMENT_ID",
)


@pytest.fixture(scope="module")
def signer() -> rf.Signer:
    return rf.Signer.generate(issuer="hospital-audit", key_id="srv-1")


def _config(provider: Any, **changes: Any) -> ServerConfig:
    base: dict[str, Any] = {
        "api_keys": KEYS,
        "dev_mode": False,
        "max_body_bytes": 1 << 20,
        "rate_limit_per_min": 600,
        "request_timeout_s": 10.0,
        "cors_origins": (),
        "signer": provider,
        "signing_deployment_id": None if provider is None else "prod",
    }
    return ServerConfig(**{**base, **changes})


def _client(config: ServerConfig) -> TestClient:
    return TestClient(build_app(config=config))


def _audit(client: TestClient, key: str = "both", body: Any = None, **kw: Any) -> Any:
    headers = {"Authorization": f"Bearer {key}", **kw.pop("headers", {})}
    return client.post("/v1/audit/drift", json=DRIFT if body is None else body, headers=headers)


def _pem(signer: rf.Signer) -> bytes:
    return signer.private_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _private(path: Path, data: bytes) -> Path:
    path.write_bytes(data)
    path.chmod(0o600)
    return path


@pytest.fixture
def box(tmp_path: Path) -> Path:
    folder = Path(os.path.realpath(tmp_path)) / "keys"
    folder.mkdir(mode=0o700)
    folder.chmod(0o700)
    return folder


@pytest.fixture
def env(box: Path, signer: rf.Signer, monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    """The environment of a server that signs with an unencrypted key file."""
    for name in list(os.environ):
        if name.startswith("REGAUDIT_FHE_"):
            monkeypatch.delenv(name)
    values = (str(_private(box / "key.pem", _pem(signer))), "srv-1", "hospital-audit", "prod")
    for name, value in zip(SETTINGS, values, strict=True):
        monkeypatch.setenv(name, value)
    monkeypatch.setenv("REGAUDIT_FHE_API_KEYS", "both:audit:run,audit:sign;run:audit:run")
    return monkeypatch


# --- the report -----------------------------------------------------------------------------------------


def _verdict(text: str, signer: rf.Signer, profile: str, tmp_path: Path) -> Any:
    entry = {
        "issuer": signer.issuer,
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        "primitives": ["drift"],
        "deployments": ["prod"],
    }
    store = TrustStore.from_dict({"entries": {signer.key_id: entry}})
    folder = Path(os.path.realpath(tmp_path)) / profile
    folder.mkdir(mode=0o700)
    folder.chmod(0o700)
    policy = VerificationPolicy(
        profile=profile,
        trust_store=store,
        max_age=timedelta(minutes=5),
        replay_cache=SqliteReplayCache(str(folder / "replay.db"), private_storage=True),
        replay_mode="record",
        verifier_id="buyer",
    )
    return verify_trusted(text, store, policy=policy)


@pytest.mark.parametrize(
    "profile, audience, reasons",
    [
        ("confidential", (), ()),
        ("secure-v1", (), ()),
        ("confidential", ("buyer",), ()),
        ("high-assurance", ("other", "buyer"), ()),
        ("high-assurance", (), ("AUDIENCE_MISMATCH",)),
        ("confidential", ("other",), ("AUDIENCE_MISMATCH",)),
    ],
)
def test_a_server_report_is_trusted_by_a_strict_verifier(
    profile, audience, reasons, signer, tmp_path
):
    answer = _audit(_client(_config(signer, signing_audience=audience)))
    assert answer.status_code == 200
    result = _verdict(answer.text, signer, profile, tmp_path)
    assert result.reasons == reasons
    assert (result.verdict.value == "TRUSTED") is (reasons == ())


def test_what_the_report_states(signer):
    client = _client(_config(signer, signing_audience=("buyer",)))
    first, second = _audit(client).json(), _audit(client).json()
    assert first["schema"].endswith("report.v2")
    assert (first["issuer"], first["key_id"]) == ("hospital-audit", "srv-1")
    assert (first["deployment_id"], first["audience"]) == ("prod", ["buyer"])
    assert first["input_commitments"] == commitments_for(DRIFT)
    assert first["regulations"] == [] and first["parameter_set"]["security_bits"] == 0
    assert first["audit_run_id"] != second["audit_run_id"]


@pytest.mark.parametrize(
    "field",
    ["issuer", "key_id", "deployment_id", "audience", "audit_run_id", "issued_at", "signer"],
)
def test_a_caller_cannot_choose_the_identity(field, signer):
    client = _client(_config(signer))
    assert _audit(client, body={**DRIFT, field: "x"}).status_code == 422
    header = {f"X-Regaudit-{field.replace('_', '-')}": "x", field.replace("_", "-"): "x"}
    body = _audit(client, headers=header).json()
    assert (body["issuer"], body["key_id"], body["deployment_id"]) == (
        "hospital-audit",
        "srv-1",
        "prod",
    )
    assert "audience" not in body


def test_without_a_key_nothing_changes():
    client = _client(_config(None))
    for key in ("run", "both", "admin"):
        answer = _audit(client, key)
        assert answer.status_code == 200
        assert answer.json()["schema"].endswith("report.v1")
        assert answer.json()["issuer"] == "regaudit-fhe-ephemeral"
    assert _audit(client, "sign").status_code == 403


# --- permission -----------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "key, status, missing",
    [
        ("both", 200, None),
        ("admin-sign", 200, None),
        ("run", 403, "audit:sign"),
        ("sign", 403, "audit:run"),
        ("admin", 403, "audit:sign"),
        ("nobody", 401, None),
    ],
)
def test_signing_needs_its_own_permission(key, status, missing, signer):
    client = _client(_config(signer))
    answer = _audit(client, key)
    assert answer.status_code == status
    if missing:
        assert answer.json() == {"detail": f"missing required scope(s): {missing}"}
    if (
        status != 200
    ):  # refused before the body is read: a body that is not JSON gives the same answer
        headers = {"Authorization": f"Bearer {key}"}
        broken = client.post("/v1/audit/drift", content=b"{", headers=headers)
        assert (broken.status_code, broken.json()) == (status, answer.json())


def test_admin_still_covers_the_other_routes(signer):
    client = _client(_config(signer))
    headers = {"Authorization": "Bearer admin"}
    assert client.get("/v1/schemas", headers=headers).status_code == 200
    assert client.post("/v1/verify", json={}, headers=headers).status_code not in (401, 403)


# --- startup refusals ----------------------------------------------------------------------------------


@pytest.fixture
def no_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail if the server app is built although its key cannot be used."""

    def built(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("an app was built without the configured key")

    monkeypatch.setattr("regaudit_fhe.server.FastAPI", built)


def _refused(match: str) -> str:
    with pytest.raises(PolicyError, match=match) as caught:
        build_app(config=load_config_from_env())
    return str(caught.value)


def test_the_environment_turns_signing_on(env, signer):
    body = _audit(_client(load_config_from_env())).json()
    assert body["receipt"]["public_key_pem"] == signer.public_key_pem()
    env.setenv("REGAUDIT_FHE_SIGNING_AUDIENCE", "buyer, regulator")
    assert _audit(_client(load_config_from_env())).json()["audience"] == ["buyer", "regulator"]


def test_an_encrypted_key_opens_with_its_passphrase_file(env, box, signer):
    _private(box / "key.pem", encrypted_pkcs8_pem(signer.private_key, PASSPHRASE))
    secret = _private(box / "pass", PASSPHRASE + b"\n")
    env.setenv("REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE", str(secret))
    config = load_config_from_env()
    assert config.signing_key_unencrypted is False
    assert _audit(_client(config)).json()["receipt"]["public_key_pem"] == signer.public_key_pem()


@pytest.mark.parametrize("name", SETTINGS)
def test_an_incomplete_set_of_settings_is_refused(name, env, no_fallback):
    env.setenv(name, "")
    assert name in _refused("missing").rsplit("missing", 1)[1]


@pytest.mark.parametrize("name", ["PASSPHRASE_FILE", "AUDIENCE"])
def test_an_optional_setting_alone_is_refused(name, env, no_fallback):
    for required in SETTINGS:
        env.delenv(required)
    env.setenv(getattr(_server_signing, name), "x")
    _refused("missing")


@pytest.mark.parametrize("audience", [",", "buyer,", "buyer,,x", " ", "buyer,buyer"])
def test_a_malformed_audience_is_refused(audience, env, no_fallback):
    env.setenv("REGAUDIT_FHE_SIGNING_AUDIENCE", audience)
    _refused("AUDIENCE|audience")


@pytest.mark.parametrize("name", SETTINGS[1:])
@pytest.mark.parametrize("value", ["name ", " name", "name\n", "x" * 5000])
def test_a_name_no_verifier_could_match_is_refused(name, value, env, no_fallback):
    env.setenv(name, value)
    _refused("spaces at the ends|cannot be used in a report")


def test_a_missing_key_file_is_refused(env, box, no_fallback):
    (box / "key.pem").unlink()
    _refused("cannot use")


@pytest.mark.parametrize("target", ["key.pem", "pass"])
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o620, 0o602])
def test_a_file_others_can_read_or_write_is_refused(mode, target, env, box, signer, no_fallback):
    _private(box / "key.pem", encrypted_pkcs8_pem(signer.private_key, PASSPHRASE))
    env.setenv("REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE", str(_private(box / "pass", PASSPHRASE)))
    load_config_from_env()  # good until the mode changes
    (box / target).chmod(mode)
    _refused("too open")


@pytest.mark.parametrize("target", ["key.pem", "pass"])
def test_a_folder_others_can_change_is_refused(target, env, box, signer, no_fallback):
    shared = box / "shared"
    shared.mkdir()
    _private(box / "key.pem", encrypted_pkcs8_pem(signer.private_key, PASSPHRASE))
    _private(box / "pass", PASSPHRASE)
    moved = shared / target
    (box / target).rename(moved)
    paths = {"key.pem": box / "key.pem", "pass": box / "pass", target: moved}
    env.setenv("REGAUDIT_FHE_SIGNING_KEY", str(paths["key.pem"]))
    env.setenv("REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE", str(paths["pass"]))
    shared.chmod(0o700)
    load_config_from_env()
    shared.chmod(0o770)
    _refused("writable by group or others")


def test_a_link_through_a_folder_others_can_change_is_refused(env, box, no_fallback):
    """The key's own folder is private, but the setting reaches it through one that is not."""
    shared = box / "shared"
    shared.mkdir()
    shared.chmod(0o770)
    (shared / "link.pem").symlink_to(os.environ["REGAUDIT_FHE_SIGNING_KEY"])
    env.setenv("REGAUDIT_FHE_SIGNING_KEY", str(shared / "link.pem"))
    _refused("REGAUDIT_FHE_SIGNING_KEY")


def test_a_second_name_for_the_key_file_is_refused(env, box, no_fallback):
    os.link(box / "key.pem", box / "copy.pem")
    _refused("more than one name")


def test_a_pipe_or_folder_is_not_a_key_file(env, box, no_fallback):
    env.setenv("REGAUDIT_FHE_SIGNING_KEY", str(box))
    _refused("cannot use")
    os.mkfifo(box / "pipe", 0o600)
    env.setenv("REGAUDIT_FHE_SIGNING_KEY", str(box / "pipe"))
    _refused("not a regular file")


@pytest.mark.parametrize("right", ["read", "write"])
def test_an_acl_that_lets_others_read_or_write_the_key_is_refused(right, env, box, no_fallback):
    """A real ACL on macOS. Elsewhere the reader is replaced, to see that its answer is used."""
    load_config_from_env()
    if sys.platform == "darwin":
        command = ["/bin/chmod", "+a", f"group:everyone allow {right}", str(box / "key.pem")]
        subprocess.run(command, check=True)  # noqa: S603 - a fixed command on a test file
    else:
        found = "an ACL on the file lets another principal read or write it"
        env.setattr("regaudit_fhe._signing_key.secret_acl_problem", lambda _what, _fd: found)
    assert (box / "key.pem").stat().st_mode & 0o777 == 0o600
    _refused("an ACL on the file lets another principal read or write it")


@pytest.mark.parametrize(
    "rights, bad",
    [("read", True), ("write", True), ("read,readattr", True), ("readattr,readsecurity", False)],
)
def test_the_acl_rule_for_a_secret(rights, bad):
    text = f"!#acl 1\ngroup:ABCDEFAB-CDEF-ABCD-EFAB-CDEF0000000C:everyone:12:allow:{rights}\n"
    assert (_storage_policy._acl_text_problem(text, "x", secret=True) is not None) is bad


def _ec_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@pytest.mark.parametrize(
    "case, match",
    [
        ("wrong", "wrong passphrase"),
        ("absent", "REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE"),
        ("not_needed", "not encrypted"),
        ("empty", "empty"),
        ("missing_file", "cannot use"),
        ("garbage", "not an unencrypted Ed25519"),
        ("ec", "not an unencrypted Ed25519"),
        ("big", "too large"),
    ],
)
def test_a_key_that_cannot_be_opened_is_refused(
    case, match, env, box, signer, no_fallback, capfd, caplog
):
    encrypted = encrypted_pkcs8_pem(signer.private_key, PASSPHRASE)
    plain = {"not_needed": _pem(signer), "garbage": b"SECRET-CONTENT", "ec": _ec_key()}
    plain["big"] = _pem(signer) + b"#" * (64 * 1024)
    _private(box / "key.pem", plain.get(case, encrypted))
    if case in ("wrong", "not_needed", "empty", "missing_file"):
        value = {"wrong": b"another passphrase 5520", "empty": b""}.get(case, PASSPHRASE)
        secret = _private(box / "pass", value)
        if case == "missing_file":
            secret.unlink()
        env.setenv("REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE", str(secret))
    message = _refused(match)
    out, err = capfd.readouterr()
    for text in (message, out, err, caplog.text):
        for secret_text in ("correct horse", "another passphrase", "SECRET-CONTENT", "MC4CAQAw"):
            assert secret_text not in text


def test_development_mode_is_refused(env, no_fallback):
    env.setenv("REGAUDIT_FHE_DEV_MODE", "1")
    _refused("development mode")


@pytest.mark.parametrize(
    "keys, usable",
    [
        ({}, False),
        ({"a": frozenset({"admin"})}, False),
        ({"a": frozenset({"audit:run"}), "b": frozenset({"audit:sign"})}, False),
        ({"a": frozenset({"admin", "audit:sign"})}, True),
        ({"a": frozenset({"audit:run", "audit:sign"})}, True),
    ],
)
def test_a_server_nobody_could_ask_is_refused(keys, usable, signer):
    if usable:
        build_app(config=_config(signer, api_keys=keys))
        return
    with pytest.raises(PolicyError, match="no API key"):
        build_app(config=_config(signer, api_keys=keys))


@pytest.mark.parametrize(
    "changes",
    [
        {"signing_deployment_id": None},
        {"signing_deployment_id": ""},
        {"signing_deployment_id": 5},
        {"signing_audience": "buyer"},
        {"signing_audience": (5,)},
        {"signing_timeout_s": 0},
        {"signing_timeout_s": float("nan")},
        {"signing_timeout_s": True},
        {"signer": object()},
    ],
)
def test_an_embedded_server_gets_the_same_checks(changes, signer, no_fallback):
    with pytest.raises(PolicyError):
        build_app(config=dataclasses.replace(_config(signer), **changes))


@pytest.mark.parametrize("changes", [{"signing_deployment_id": "p"}, {"signing_audience": ("b",)}])
def test_signing_fields_without_a_signer_are_refused(changes, no_fallback):
    with pytest.raises(PolicyError, match="need a signer"):
        build_app(config=_config(None, **changes))


def test_the_command_refuses_to_start(env, box, monkeypatch, capsys):
    pytest.importorskip("uvicorn")
    monkeypatch.setattr("uvicorn.run", lambda *_a, **_k: pytest.fail("the server was started"))
    (box / "key.pem").chmod(0o644)
    assert cli.main(["serve"]) == 2
    assert "refusing to start" in capsys.readouterr().err


# --- an external signer --------------------------------------------------------------------------------


class _External:
    """Signs like a KMS until ``behaviour`` is changed."""

    issuer, key_id = "hospital-audit", "kms-1"

    def __init__(self, signer: rf.Signer) -> None:
        self.inner = signer
        self.behaviour: Any = signer.sign
        self.bodies: list[bytes] = []

    def public_key_pem(self) -> str:
        return self.inner.public_key_pem()

    def sign(self, body: bytes) -> bytes:
        self.bodies.append(body)
        return self.behaviour(body)


def _raise(_body: bytes) -> bytes:
    raise ValueError("token=SECRET-CONTENT")


def _exit(_body: bytes) -> bytes:
    raise SystemExit(3)


FAILURES = {
    "ValueError": _raise,
    "SystemExit": _exit,
    "not_bytes": lambda _b: "text",
    "wrong_signature": lambda _b: bytes(64),
}


@pytest.mark.parametrize("reason", FAILURES)
def test_an_external_signer_that_fails_gives_503_and_no_report(reason, signer, caplog):
    external = _External(signer)
    with caplog.at_level(logging.INFO):
        client = TestClient(
            build_app(config=_config(external), logger=logging.getLogger("test.signing"))
        )
        external.behaviour = FAILURES[reason]
        answer = _audit(client)
    assert answer.status_code == 503
    assert answer.json() == {
        "detail": "the report could not be signed; no report was issued",
        "code": "SIGNER_UNAVAILABLE",
        "operation": "audit",
    }
    assert [r.reason for r in caplog.records if r.msg == "signer_unavailable"] == [reason]
    assert not [r for r in caplog.records if r.msg == "report_signed"]
    assert "SECRET-CONTENT" not in caplog.text + answer.text
    external.behaviour = signer.sign
    assert _audit(client).status_code == 200


@pytest.mark.parametrize("reason", FAILURES)
def test_an_external_signer_that_fails_at_startup_is_refused(reason, signer, no_fallback):
    external = _External(signer)
    external.behaviour = FAILURES[reason]
    with pytest.raises(PolicyError, match=f"did not sign at startup: {reason}") as caught:
        build_app(config=_config(external))
    assert "SECRET-CONTENT" not in str(caught.value)


def test_a_signer_that_hangs_does_not_hold_the_server(signer):
    external = _External(signer)
    config = _config(external, signing_timeout_s=0.3, max_concurrent_audits=1)
    client = _client(config)
    release = threading.Event()

    def hang(body: bytes) -> bytes:
        release.wait(30)
        return signer.sign(body)

    external.behaviour = hang
    begin = time.monotonic()
    first, second = _audit(client), _audit(client)  # the second finds the only slot taken
    assert time.monotonic() - begin < 5
    assert {first.json()["code"], second.json()["code"]} == {"SIGNER_UNAVAILABLE"}
    assert client.get("/healthz").status_code == 200
    assert len(external.bodies) == 2  # the startup check and the first request
    release.set()
    external.behaviour = signer.sign
    deadline = time.monotonic() + 5
    while _audit(client).status_code != 200:
        assert time.monotonic() < deadline
        time.sleep(0.02)


def test_a_callable_provider_works(signer):
    provider = CallableKeyProvider(
        issuer="hospital-audit",
        key_id="kms-1",
        public_pem=signer.public_key_pem(),
        sign_callable=signer.sign,
    )
    assert _audit(_client(_config(provider))).json()["key_id"] == "kms-1"


def test_only_the_public_key_gets_into_a_report(signer):
    """A provider that hands over more than its public key must not have the rest published."""
    external = _External(signer)
    external.public_key_pem = lambda: signer.public_key_pem() + _pem(signer).decode()
    answer = _audit(_client(_config(external)))
    assert answer.status_code == 200
    assert "PRIVATE" not in answer.text
    assert answer.json()["receipt"]["public_key_pem"] == signer.public_key_pem()


def test_a_broken_identity_does_not_show_the_provider_text(signer, no_fallback):
    def broken() -> str:
        raise RuntimeError("SECRET-CONTENT")

    external = _External(signer)
    external.public_key_pem = broken
    with pytest.raises(PolicyError, match="RuntimeError") as caught:
        build_app(config=_config(external))
    assert "SECRET-CONTENT" not in "".join(traceback.format_exception(caught.value))


def test_the_identity_is_read_once(signer):
    external = _External(signer)
    client = _client(_config(external))
    external.issuer = "someone-else"  # type: ignore[misc]
    external.inner = rf.Signer.generate(issuer="x")
    body = _audit(client).json()
    assert body["issuer"] == "hospital-audit"
    assert body["receipt"]["public_key_pem"] == signer.public_key_pem()


def test_the_startup_signature_fits_no_report(signer):
    external = _External(signer)
    client = _client(_config(external))
    assert _audit(client).status_code == 200
    check, report = external.bodies
    assert check == b"regaudit-fhe/server/startup-check\x00"
    assert report.startswith(b"regaudit-fhe/report/v2/sign\x00")


# --- what can be read from outside, and the log --------------------------------------------------------


def test_keys_and_inputs_stay_out_of_logs_and_answers(env, box, signer, capfd):
    _private(box / "key.pem", encrypted_pkcs8_pem(signer.private_key, PASSPHRASE))
    env.setenv("REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE", str(_private(box / "pass", PASSPHRASE)))
    config = load_config_from_env()
    client = _client(config)
    # Digits that no duration, time or random id in a log line can contain by chance: a request once took "0.25" ms.
    secret_input = 0.250718281828459
    signed = _audit(client, body={**DRIFT, "q": [secret_input, 0.25, 0.5]}).json()
    answers = [client.get(p).text for p in ("/healthz", "/readyz", "/version", "/openapi.json")]
    answers += [
        _audit(client, "run").text,
        _audit(client, body={"p": "x"}).text,
        json.dumps(signed),
    ]
    log = "".join(capfd.readouterr())
    raw = signer.private_key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    for text in (*answers, log, repr(config)):
        for secret in (PASSPHRASE.decode(), "PRIVATE KEY", raw.hex(), str(box)):
            assert secret not in text
    records = [json.loads(line) for line in log.splitlines() if line.startswith("{")]
    (record,) = [r for r in records if r["msg"] == "report_signed"]
    assert record["audit_run_id"] == signed["audit_run_id"]
    assert record["envelope_digest"] == signed["receipt"]["sha256"]
    assert (record["primitive"], record["signing_key_id"]) == ("drift", "srv-1")
    assert record["key_id"] not in ("both", "srv-1") and record["request_gone"] is False
    assert str(secret_input) not in log and "718281828" not in log


@pytest.mark.parametrize("encrypted", [False, True])
def test_startup_says_when_the_key_file_is_not_encrypted(encrypted, signer, caplog):
    config = _config(signer, signing_key_unencrypted=not encrypted)
    with caplog.at_level(logging.INFO):
        build_app(config=config, logger=logging.getLogger("test.signing"))
    messages = [r.msg for r in caplog.records]
    assert ("signing_key_not_encrypted" in messages) is not encrypted
    assert "signing_enabled" in messages


def test_the_warning_matches_what_the_server_does(signer):
    with_key = _client(_config(signer)).get("/readyz").json()["privacy_boundary_warning"]
    without = _client(_config(None)).get("/readyz").json()["privacy_boundary_warning"]
    assert "ephemeral" in without and "ephemeral" not in with_key
    assert "not that its inputs were real" in with_key
    assert "NOT A PRIVACY BOUNDARY" in with_key


def test_a_request_that_is_gone_gets_no_report(signer, monkeypatch, caplog):
    """The request times out during the calculation, so nothing is signed afterwards."""
    external = _External(signer)
    started, finish = threading.Event(), threading.Event()
    real = cli._run_primitive

    def slow(primitive: str, payload: dict[str, Any]) -> Any:
        started.set()
        finish.wait(10)
        return real(primitive, payload)

    monkeypatch.setattr("regaudit_fhe.server._run_primitive", slow)
    app = build_app(config=_config(external, request_timeout_s=0.3, max_concurrent_audits=1))
    with TestClient(app) as client:  # one event loop for all requests, as in a real server
        assert _audit(client).status_code == 504
        assert started.is_set()
        finish.set()
        monkeypatch.setattr("regaudit_fhe.server._run_primitive", real)
        deadline = time.monotonic() + 5
        while (answer := _audit(client)).status_code != 200:  # until the abandoned job is done
            assert time.monotonic() < deadline
            time.sleep(0.02)
    assert len(external.bodies) == 2  # the startup check and the report that was answered
    assert answer.json()["issuer"] == "hospital-audit"


@pytest.mark.parametrize("fails", [False, True])
def test_a_signature_that_ends_after_the_request_is_logged(fails, signer, caplog):
    """The caller got a 504 while the signer was still busy. The log says what became of the signature."""
    external = _External(signer)
    app = build_app(
        config=_config(external, request_timeout_s=0.3), logger=logging.getLogger("test.signing")
    )
    finish = threading.Event()

    def late(body: bytes) -> bytes:
        finish.wait(10)
        if fails:
            raise RuntimeError("SECRET-CONTENT")
        return signer.sign(body)

    external.behaviour = late
    event = "signer_unavailable" if fails else "report_signed"
    with caplog.at_level(logging.INFO), TestClient(app) as client:
        assert _audit(client).status_code == 504
        assert not [r for r in caplog.records if r.msg == event]
        finish.set()
        deadline = time.monotonic() + 5
        while not (found := [r for r in caplog.records if r.msg == event]):
            assert time.monotonic() < deadline
            time.sleep(0.02)
    assert [r.request_gone for r in found] == [True]
    assert "SECRET-CONTENT" not in caplog.text
