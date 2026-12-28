"""A client that sends many requests ahead and reads nothing must not keep its connection busy.

uvicorn worked through every queued request first, and an unread answer had no limit at all, so a few hundred such clients
made health checks fail.
"""

from __future__ import annotations

import asyncio
import errno
import socket
import threading
import time
from typing import Any

import pytest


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
