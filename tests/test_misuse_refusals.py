"""Three ways to misuse a server or a report that must be refused.

* A client that sends many requests ahead and reads nothing must not keep its connection busy. uvicorn worked through every
  queued request first, so the limit for an unread answer started late, and health checks failed meanwhile.
* The development mode has no authentication, so a web page of another host must not be able to use it.
* A ``report.v1`` that names ``ai_run`` holds a statement whose content nothing checks.
"""

from __future__ import annotations

import asyncio
import dataclasses
import socket
import threading
import time
from typing import Any

import pytest

import regaudit_fhe as rf

NOW_BODY = {"p": [0.5, 0.5], "q": [0.4, 0.6]}


@pytest.fixture
def server() -> Any:
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    import regaudit_fhe.server as module

    return module


# --- requests sent ahead ----------------------------------------------------------------------------------------------


@pytest.fixture(params=["httptools", "h11"])
def counting(request: pytest.FixtureRequest, server: Any, monkeypatch: pytest.MonkeyPatch) -> Any:
    """A running server with each of uvicorn's two parsers, and the number of requests its application has seen."""
    uvicorn = pytest.importorskip("uvicorn")
    pytest.importorskip(request.param)
    import uvicorn.protocols.http.auto as auto
    from uvicorn.protocols.http.h11_impl import H11Protocol
    from uvicorn.protocols.http.httptools_impl import HttpToolsProtocol

    monkeypatch.setattr(
        auto, "AutoHTTPProtocol", H11Protocol if request.param == "h11" else HttpToolsProtocol
    )
    seen: list[str] = []
    go = threading.Event()

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["path"])
        while scope["path"] == "/wait" and not go.is_set():
            await asyncio.sleep(0.01)
        headers = [(b"content-length", b"2")]
        await send({"type": "http.response.start", "status": 200, "headers": headers})
        await send({"type": "http.response.body", "body": b"ok"})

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
    end = time.monotonic() + 20
    while not running.started and time.monotonic() < end:
        time.sleep(0.02)
    try:
        yield listener.getsockname()[:2], seen, go
    finally:
        go.set()
        running.should_exit = True
        thread.join(20)


def _get(path: str) -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode()


def _read_all(client: socket.socket, until: int) -> bytes:
    got = b""
    client.settimeout(10)
    try:
        while got.count(b"\r\n\r\nok") < until:
            chunk = client.recv(1 << 16)
            if not chunk:
                break
            got += chunk
    except ConnectionError:
        pass
    return got


def test_a_connection_with_too_many_requests_waiting_is_dropped(server: Any, counting: Any) -> None:
    address, seen, go = counting
    with socket.create_connection(address, 10) as client:
        client.sendall(_get("/wait"))
        time.sleep(0.3)  # the first answer is being made
        client.sendall(_get("/later") * (server.MAX_PIPELINED + 5))
        assert b"ok" not in _read_all(client, 1)  # closed, not answered
    go.set()
    time.sleep(0.3)
    assert seen == ["/wait"]  # what was waiting is not worked through afterwards


def test_a_few_requests_sent_ahead_are_answered_in_order(server: Any, counting: Any) -> None:
    address, seen, go = counting
    go.set()
    paths = [f"/{i}" for i in range(server.MAX_PIPELINED)]
    with socket.create_connection(address, 10) as client:
        client.sendall(b"".join(_get(path) for path in paths))
        assert _read_all(client, len(paths)).count(b"\r\n\r\nok") == len(paths)
    assert seen == paths


# --- the development mode and web pages -------------------------------------------------------------------------------


def _client(server: Any, *, dev: bool, cors: tuple[str, ...] = ()) -> Any:
    from ._asgi import client_for

    return client_for(
        server.build_app(
            config=server.ServerConfig(
                api_keys={} if dev else {"key": frozenset({"admin"})},
                dev_mode=dev,
                max_body_bytes=100_000,
                rate_limit_per_min=600,
                request_timeout_s=10.0,
                cors_origins=cors,
            )
        )
    )


@pytest.mark.parametrize(
    ("origin", "status"),
    [
        (None, 200),
        ("http://localhost:3000", 200),
        ("http://127.0.0.1:8080", 200),
        ("http://[::1]:8080", 200),
        ("https://pages.example", 200),  # named in the CORS setting
        ("https://evil.example", 403),
        ("http://localhost.evil.example", 403),
        ("http://127.0.0.1@evil.example", 403),
        ("http://[broken", 403),
        ("null", 403),
        ("", 403),
    ],
)
def test_the_development_mode_refuses_web_pages_of_other_hosts(
    server: Any, origin: str | None, status: int
) -> None:
    client = _client(server, dev=True, cors=("https://pages.example",))
    headers = {} if origin is None else {"origin": origin}
    assert client.post("/v1/audit/drift", json=NOW_BODY, headers=headers).status_code == status


def test_the_origin_is_not_read_when_a_key_is_needed(server: Any) -> None:
    client = _client(server, dev=False)
    headers = {"origin": "https://any.example", "authorization": "Bearer key"}
    assert client.post("/v1/audit/drift", json=NOW_BODY, headers=headers).status_code == 200


# --- an ai_run statement in the old format ----------------------------------------------------------------------------


@pytest.mark.parametrize("named", [True, False], ids=["enrolled-for-ai_run", "enrolled-for-all"])
def test_a_report_v1_that_names_ai_run_is_refused(named: bool) -> None:
    signer = rf.Signer.generate(issuer="lab", key_id="lab-1")
    entry: dict[str, Any] = {
        "issuer": "lab",
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
    }
    if named:
        entry["primitives"] = ["ai_run", "drift"]
    store = rf.TrustStore.from_dict({"entries": {"lab-1": entry}})
    report = rf.audit_drift([0.5, 0.5], [0.4, 0.6])
    good = rf.envelope("drift", report, signer=signer)
    assert rf.verify_trusted(good.to_json(), store).verdict is rf.TrustVerdict.TRUSTED

    from regaudit_fhe.reports import canonical_json, sha256_hex, verify_envelope

    forged = dataclasses.replace(good, primitive="ai_run", result={"claims": "anything"})
    body = canonical_json(forged.signed_body())
    import base64

    forged.receipt = {
        **good.receipt,
        "sha256": sha256_hex(body),
        "signature_b64": base64.b64encode(signer.sign(body)).decode("ascii"),
    }
    out = rf.verify_trusted(forged.to_json(), store)
    assert out.verdict is not rf.TrustVerdict.TRUSTED
    assert "PRIMITIVE_NOT_ALLOWED" in out.reasons and "SIGNATURE_INVALID" not in out.reasons
    assert verify_envelope(good, trust_store=store).issuer_trusted
    assert not verify_envelope(forged, trust_store=store).issuer_trusted
