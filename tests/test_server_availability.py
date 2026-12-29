"""Availability hardening of the HTTP server: stalled bodies, budget release, 422 size, verify structure.

AI-assisted engineering tests, not an audit. Everything runs in process at the ASGI level (no sockets) with small
sizes and short deadlines. ``test_*_still_*`` and ``*_control`` tests are positive controls: a well-behaved
request, or a large-but-legal one, must keep working.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time
from typing import Any

import numpy as np
import pytest

pytest.importorskip("fastapi")

from regaudit_fhe import Signer, audit_fairness, envelope, server
from regaudit_fhe._limits import IngressBudget
from regaudit_fhe.replay import InMemoryReplayCache
from regaudit_fhe.report_v2 import envelope_v2
from regaudit_fhe.server import ServerConfig, build_app, load_config_from_env
from regaudit_fhe.trust import TrustStore
from regaudit_fhe.verification import PolicyError

GOOD = {
    "y_true": [1, 0, 1, 0],
    "y_pred": [1, 0, 1, 1],
    "group_a": [1, 1, 0, 0],
    "group_b": [0, 0, 1, 1],
}
GOOD_BODY = json.dumps(GOOD).encode()


def _cfg(**overrides: Any) -> ServerConfig:
    base: dict[str, Any] = dict(
        api_keys={},
        dev_mode=True,
        max_body_bytes=1 << 20,
        rate_limit_per_min=10**6,
        request_timeout_s=30.0,
        cors_origins=(),
    )
    base.update(overrides)
    return ServerConfig(**base)


@pytest.fixture
def budgets(monkeypatch: pytest.MonkeyPatch) -> list[IngressBudget]:
    made: list[IngressBudget] = []

    class Spy(IngressBudget):
        def __init__(self, limit: int) -> None:
            super().__init__(limit)
            made.append(self)

    monkeypatch.setattr(server, "IngressBudget", Spy)
    return made


def _scope(path: str, headers: list[tuple[bytes, bytes]] | None = None) -> dict[str, Any]:
    return {
        "type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST",
        "scheme": "http", "path": path, "raw_path": path.encode(), "query_string": b"",
        "root_path": "", "client": ("127.0.0.1", 1234), "server": ("127.0.0.1", 8000),
        "headers": [(b"host", b"t"), (b"content-type", b"application/json"), *(headers or [])],
    }  # fmt: skip


async def _call(
    app: Any, path: str, receive: Any, headers: list[tuple[bytes, bytes]] | None = None
) -> tuple[Any, bytes, float]:
    sent: list[dict[str, Any]] = []

    async def send(m: dict[str, Any]) -> None:
        sent.append(m)

    t0 = time.perf_counter()
    await app(_scope(path, headers), receive, send)
    dt = time.perf_counter() - t0
    status = next((m["status"] for m in sent if m["type"] == "http.response.start"), None)
    return (
        status,
        b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"),
        dt,
    )


def _whole(body: bytes) -> Any:
    done = False

    async def receive() -> dict[str, Any]:
        nonlocal done
        if done:
            await asyncio.sleep(3600)
        done = True
        return {"type": "http.request", "body": body, "more_body": False}

    return receive


def _stalled(first: bytes) -> Any:
    """One partial chunk, then silence: the client neither sends nor disconnects."""
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": first, "more_body": True}
        await asyncio.sleep(3600)
        return {"type": "http.disconnect"}

    return receive


def _paced(
    body: bytes,
    pieces: int,
    gap: float,
    delivered: list[bytes] | None = None,
    stop_after: int | None = None,
) -> Any:
    """The body in ``pieces`` chunks with ``gap`` seconds between them (slow but alive).

    Every chunk handed to the server is appended to ``delivered``. With ``stop_after``
    the client goes silent (neither sends nor disconnects) after that many chunks.
    """
    size = -(-len(body) // pieces)
    chunks = [body[i : i + size] for i in range(0, len(body), size)]
    assert len(chunks) == pieces
    i = 0

    async def receive() -> dict[str, Any]:
        nonlocal i
        if stop_after is not None and i >= stop_after:
            await asyncio.sleep(3600)
        if i:
            await asyncio.sleep(gap)
        chunk = chunks[i]
        i += 1
        if delivered is not None:
            delivered.append(chunk)
        return {"type": "http.request", "body": chunk, "more_body": i < len(chunks)}

    return receive


def _disconnecting(first: bytes) -> Any:
    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": first, "more_body": True}
        return {"type": "http.disconnect"}

    return receive


def _padded(n: int) -> bytes:
    return GOOD_BODY + b" " * (n - len(GOOD_BODY))


AUDIT = "/v1/audit/fairness"


# ---------------------------------------------------------------------------
# (a) stalled bodies: inactivity deadline
# ---------------------------------------------------------------------------


def test_a_stalled_body_is_answered_408_and_frees_the_budget_for_the_next_request(
    budgets: list[IngressBudget],
) -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(
                max_body_bytes=32768,
                max_inflight_body_bytes=65536,
                request_timeout_s=30.0,
                body_idle_timeout_s=0.4,
                dev_mode=False,
                api_keys={k: frozenset({"admin"}) for k in ("k-0", "k-1", "k-2")},
            )
        )
        b = budgets[-1]

        def key(n: int) -> list[tuple[bytes, bytes]]:
            return [(b"authorization", b"Bearer k-%d" % n)]

        # Two callers, because one alone cannot use up the budget.
        stall = [
            asyncio.ensure_future(_call(app, AUDIT, _stalled(b"x" * 32000), key(n)))
            for n in range(2)
        ]
        await asyncio.sleep(0.1)
        assert b.held == 64000
        # Before the deadline the budget is exhausted: a legal request is refused.
        assert (await _call(app, AUDIT, _whole(_padded(20000)), key(2)))[0] == 503
        results = await asyncio.gather(*stall)
        assert [r[0] for r in results] == [408, 408]
        body = json.loads(results[0][1])
        assert body["code"] == "BODY_TIMEOUT" and body["operation"] == "audit"
        assert results[0][2] < 5.0  # long before the 30 s request timeout
        assert b.held == 0
        # Positive control: a legal request is served again.
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), key(2)))[0] == 200

    asyncio.run(go())


def test_a_body_that_never_starts_is_also_cut_off() -> None:
    async def never() -> dict[str, Any]:
        await asyncio.sleep(3600)
        return {"type": "http.disconnect"}

    async def go() -> None:
        app = build_app(config=_cfg(body_idle_timeout_s=0.3))
        status, _, dt = await _call(app, AUDIT, never)
        assert status == 408 and dt < 3.0

    asyncio.run(go())


def test_a_slow_but_active_client_and_a_large_legal_body_are_unaffected_control(
    budgets: list[IngressBudget],
) -> None:
    idle, pieces, gap = 1.5, 24, 0.1
    body = GOOD_BODY + b" " * 800

    async def go() -> None:
        app = build_app(config=_cfg(body_idle_timeout_s=idle))
        expected = json.loads((await _call(app, AUDIT, _whole(body)))[1])
        # 24 chunks, 0.1 s apart: ~2.4 s in total, longer than the 1.5 s idle deadline,
        # but never idle for more than 0.1 s. The 1.4 s margin per gap absorbs
        # event-loop stalls on a loaded runner (a ~0.35 s stall broke the old 0.5 s/0.15 s
        # version). Elapsed time comes from time.perf_counter, a monotonic clock.
        delivered: list[bytes] = []
        status, raw, dt = await _call(app, AUDIT, _paced(body, pieces, gap, delivered))
        assert status == 200, raw
        assert len(delivered) == pieces and b"".join(delivered) == body
        served = json.loads(raw)
        # The whole body was parsed: same input commitments and result as a one-piece send.
        assert served["input_commitments"] == expected["input_commitments"]
        assert served["result"] == expected["result"]
        assert dt > idle
        # Negative control, same config: a client that sends 4 chunks and then goes
        # silent is cut off by the idle deadline, which cannot fire before it is due.
        delivered = []
        status, raw, dt = await _call(app, AUDIT, _paced(body, pieces, gap, delivered, 4))
        assert status == 408 and json.loads(raw)["code"] == "BODY_TIMEOUT"
        assert len(delivered) == 4
        assert dt > idle
        # A 900 KB legal body in one piece.
        assert (await _call(app, AUDIT, _whole(_padded(900_000))))[0] == 200
        assert budgets[-1].held == 0

    asyncio.run(go())


def test_the_idle_deadline_can_be_switched_off() -> None:
    async def go() -> None:
        app = build_app(config=_cfg(body_idle_timeout_s=0, request_timeout_s=0.5))
        status, _, _ = await _call(app, AUDIT, _stalled(b"x" * 10))
        assert status == 504  # only the whole-request timeout, as before

    asyncio.run(go())


# ---------------------------------------------------------------------------
# (a2) minimum body rate: a grace period, then each byte buys 1/rate seconds more
#      (the scheme of Apache mod_reqtimeout's ``body=20,MinRate=500``)
# ---------------------------------------------------------------------------

SLOW_BODY = GOOD_BODY + b" " * (700 - len(GOOD_BODY))  # 35 chunks of 20 bytes, 0.1 s apart: 200 B/s


def test_the_minimum_rate_is_on_by_default() -> None:
    cfg = _cfg()  # does not set the rate, so these are the dataclass defaults
    assert (cfg.body_min_rate_bps, cfg.body_min_rate_grace_s) == (500, 20.0)


def test_a_body_slower_than_the_minimum_rate_is_answered_408_and_frees_the_budget(
    budgets: list[IngressBudget],
) -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(body_idle_timeout_s=5.0, body_min_rate_bps=400, body_min_rate_grace_s=0.5)
        )
        delivered: list[bytes] = []
        status, raw, dt = await _call(app, AUDIT, _paced(SLOW_BODY, 35, 0.1, delivered))
        assert status == 408, raw
        body = json.loads(raw)
        assert body["code"] == "BODY_TOO_SLOW" and body["operation"] == "audit"
        # The deadline is 0.5 s + received/400 s, so 200 B/s falls behind it after about 1.1 s.
        assert 0.5 < dt < 4.0 and len(delivered) < 35
        assert budgets[-1].held == 0
        # Positive control, same config: the same body at 2000 B/s is served.
        assert (await _call(app, AUDIT, _paced(SLOW_BODY, 7, 0.05)))[0] == 200

    asyncio.run(go())


def test_a_slow_body_above_the_minimum_rate_is_served_after_the_grace_period() -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(body_idle_timeout_s=5.0, body_min_rate_bps=100, body_min_rate_grace_s=0.5)
        )
        status, raw, dt = await _call(app, AUDIT, _paced(SLOW_BODY, 35, 0.1))
        assert status == 200, raw
        assert dt > 2.0  # well past the 0.5 s grace period

    asyncio.run(go())


def test_with_the_minimum_rate_off_the_same_slow_body_is_served() -> None:
    async def go() -> None:
        app = build_app(config=_cfg(body_idle_timeout_s=5.0, body_min_rate_bps=0))
        status, raw, _ = await _call(app, AUDIT, _paced(SLOW_BODY, 35, 0.1))
        assert status == 200, raw

    asyncio.run(go())


def test_the_idle_deadline_and_the_minimum_rate_are_told_apart() -> None:
    async def never() -> dict[str, Any]:
        await asyncio.sleep(3600)
        return {"type": "http.disconnect"}

    async def go() -> None:
        # The idle deadline comes first: BODY_TIMEOUT.
        app = build_app(
            config=_cfg(body_idle_timeout_s=0.3, body_min_rate_bps=100, body_min_rate_grace_s=5.0)
        )
        status, raw, _ = await _call(app, AUDIT, _stalled(b"x" * 10))
        assert status == 408 and json.loads(raw)["code"] == "BODY_TIMEOUT"
        # The rate deadline comes first: BODY_TOO_SLOW, also for a body that never starts.
        app = build_app(
            config=_cfg(body_idle_timeout_s=5.0, body_min_rate_bps=100, body_min_rate_grace_s=0.3)
        )
        status, raw, dt = await _call(app, AUDIT, never)
        assert status == 408 and json.loads(raw)["code"] == "BODY_TOO_SLOW" and dt < 3.0
        # With the idle deadline off, the rate still applies.
        app = build_app(
            config=_cfg(body_idle_timeout_s=0, body_min_rate_bps=100, body_min_rate_grace_s=0.3)
        )
        status, raw, _ = await _call(app, AUDIT, _stalled(b"x" * 10))
        assert status == 408 and json.loads(raw)["code"] == "BODY_TOO_SLOW"

    asyncio.run(go())


def test_the_minimum_rate_applies_to_verify_too(budgets: list[IngressBudget]) -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(
                allow_self_signed=True,
                body_idle_timeout_s=5.0,
                body_min_rate_bps=400,
                body_min_rate_grace_s=0.5,
            )
        )
        status, raw, _ = await _call(app, "/v1/verify", _paced(SLOW_BODY, 35, 0.1))
        assert status == 408
        assert json.loads(raw)["code"] == "BODY_TOO_SLOW"
        assert json.loads(raw)["operation"] == "verify"
        assert budgets[-1].held == 0

    asyncio.run(go())


def test_a_complete_body_is_not_refused_when_the_rate_deadline_passes_between_reads(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A stall between two reads can push the clock past the deadline after the last chunk has arrived. The end of
    the body is then already there and must be taken, not refused as too slow. (A stall *during* a wait is the
    documented event-loop limitation that the idle timeout shares.)"""
    charges = 0

    class Stalling(IngressBudget):
        def charge(self, n: int) -> bool:
            nonlocal charges
            charges += 1
            if charges == 2:
                time.sleep(1.0)  # blocks the event loop past the 0.5 s deadline, outside any wait
            return super().charge(n)

    monkeypatch.setattr(server, "IngressBudget", Stalling)
    first, rest = SLOW_BODY[:10], SLOW_BODY[10:]
    calls = 0

    async def receive() -> dict[str, Any]:
        nonlocal calls
        calls += 1
        if calls == 1:
            return {"type": "http.request", "body": first, "more_body": True}
        if calls == 2:
            return {"type": "http.request", "body": rest, "more_body": False}
        await asyncio.sleep(3600)
        return {"type": "http.disconnect"}

    async def go() -> None:
        # At 100000 B/s the 700 bytes add only 7 ms, so the deadline stays at about 0.5 s.
        app = build_app(
            config=_cfg(
                body_idle_timeout_s=5.0, body_min_rate_bps=100_000, body_min_rate_grace_s=0.5
            )
        )
        status, raw, dt = await _call(app, AUDIT, receive)
        assert status == 200, raw
        assert dt > 1.0  # the stall did happen

    asyncio.run(go())


def test_the_default_rate_reaches_both_routes(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: list[tuple[str, int, float]] = []
    real = server._read_body

    async def spy(*args: Any, **kwargs: Any) -> bytes:
        seen.append((args[3], kwargs["min_rate_bps"], kwargs["min_rate_grace_s"]))
        return await real(*args, **kwargs)

    monkeypatch.setattr(server, "_read_body", spy)

    async def go() -> None:
        app = build_app(config=_cfg(allow_self_signed=True))
        await _call(app, AUDIT, _whole(GOOD_BODY))
        await _call(app, "/v1/verify", _whole(b"{}"))

    asyncio.run(go())
    assert seen == [("audit", 500, 20.0), ("verify", 500, 20.0)]


def test_the_minimum_rate_settings_are_read_strictly(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("REGAUDIT_FHE_BODY_MIN_RATE", "REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S"):
        monkeypatch.delenv(name, raising=False)
    cfg = load_config_from_env()
    assert (cfg.body_min_rate_bps, cfg.body_min_rate_grace_s) == (500, 20.0)
    monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE", "0")
    monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "0")
    cfg = load_config_from_env()
    assert (cfg.body_min_rate_bps, cfg.body_min_rate_grace_s) == (0, 0.0)  # off
    monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE", "1000")
    monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "7.5")
    cfg = load_config_from_env()
    assert (cfg.body_min_rate_bps, cfg.body_min_rate_grace_s) == (1000, 7.5)
    for name, bad in (
        ("REGAUDIT_FHE_BODY_MIN_RATE", "-1"),
        ("REGAUDIT_FHE_BODY_MIN_RATE", "1.5"),
        ("REGAUDIT_FHE_BODY_MIN_RATE", "fast"),
        ("REGAUDIT_FHE_BODY_MIN_RATE", " 500"),
        (
            "REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S",
            "0",
        ),  # a rate with no grace period refuses every body
        ("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "nan"),
        ("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "-1"),
        ("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "1e999"),
    ):
        monkeypatch.setenv(name, bad)
        with pytest.raises(PolicyError):
            load_config_from_env()
        monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE", "1000")
        monkeypatch.setenv("REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S", "7.5")


def test_embedding_minimum_rate_values_are_validated() -> None:
    for kw in (
        {"body_min_rate_bps": True},
        {"body_min_rate_bps": -1},
        {"body_min_rate_bps": 1.5},
        {"body_min_rate_grace_s": 0},
        {"body_min_rate_grace_s": float("nan")},
        {"body_min_rate_grace_s": float("inf")},
        {"body_min_rate_grace_s": True},
        {"body_min_rate_grace_s": 10**400},  # too large for a float: refused, not an OverflowError
    ):
        with pytest.raises(PolicyError):
            build_app(config=_cfg(**kw))
    build_app(config=_cfg(body_min_rate_bps=0, body_min_rate_grace_s=0))  # off: the grace is unused


def test_idle_deadline_applies_to_verify_too(budgets: list[IngressBudget]) -> None:
    async def go() -> None:
        app = build_app(config=_cfg(body_idle_timeout_s=0.3, allow_self_signed=True))
        status, body, _ = await _call(app, "/v1/verify", _stalled(b"x" * 100))
        assert status == 408 and json.loads(body)["operation"] == "verify"
        assert budgets[-1].held == 0

    asyncio.run(go())


# ---------------------------------------------------------------------------
# (b) the budget is always released
# ---------------------------------------------------------------------------


def test_budget_is_released_after_disconnect_cancellation_and_timeout(
    budgets: list[IngressBudget],
) -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(
                max_body_bytes=32768,
                max_inflight_body_bytes=65536,
                request_timeout_s=0.5,
                body_idle_timeout_s=0,
            )
        )
        b = budgets[-1]
        # client disconnect mid-body: a quiet 400, not an unhandled exception
        status, _, _ = await _call(app, AUDIT, _disconnecting(b"x" * 30000))
        assert status == 400 and b.held == 0
        # request timeout while stalled
        status, _, _ = await _call(app, AUDIT, _stalled(b"x" * 30000))
        assert status == 504 and b.held == 0
        # the surrounding task is cancelled (server shutdown, peer reset)
        t = asyncio.ensure_future(_call(app, AUDIT, _stalled(b"x" * 30000)))
        await asyncio.sleep(0.1)
        assert b.held == 30000
        t.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(t, timeout=5)
        await asyncio.sleep(0.3)
        assert b.held == 0
        # a refused (over-budget) request releases what it had read
        assert (await _call(app, AUDIT, _whole(GOOD_BODY)))[0] == 200

    asyncio.run(go())


# ---------------------------------------------------------------------------
# (c) authenticate before reading the body (on by default since 0.3.0)
# ---------------------------------------------------------------------------

KEYS = {"k-run": frozenset({"audit:run"}), "k-read": frozenset({"audit:read"})}
BEARER = [(b"authorization", b"Bearer k-run")]
MALFORMED = b'{"y_true": [1,'


def test_by_default_the_caller_is_authenticated_before_the_body_is_read() -> None:
    pulled = 0

    async def counting() -> dict[str, Any]:
        nonlocal pulled
        pulled += 1
        return {"type": "http.request", "body": MALFORMED, "more_body": False}

    async def go() -> None:
        assert _cfg().auth_before_body is True  # the dataclass default (_cfg does not set it)
        app = build_app(config=_cfg(dev_mode=False, api_keys=KEYS))
        assert (await _call(app, AUDIT, counting))[0] == 401
        assert pulled == 0  # the body was never touched
        wrong_scope = [(b"authorization", b"Bearer k-read")]
        assert (await _call(app, AUDIT, _whole(MALFORMED), wrong_scope))[0] == 403
        assert (await _call(app, AUDIT, _whole(GOOD_BODY)))[0] == 401
        # Positive control: an authorised caller is served as before, a malformed body is still 422.
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), BEARER))[0] == 200
        assert (await _call(app, AUDIT, _whole(MALFORMED), BEARER))[0] == 422

    asyncio.run(go())


def test_auth_before_body_off_keeps_the_parse_first_order() -> None:
    async def go() -> None:
        app = build_app(config=_cfg(dev_mode=False, api_keys=KEYS, auth_before_body=False))
        assert (await _call(app, AUDIT, _whole(MALFORMED)))[0] == 422
        assert (await _call(app, AUDIT, _whole(GOOD_BODY)))[0] == 401
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), BEARER))[0] == 200

    asyncio.run(go())


def test_by_default_a_stalled_unauthenticated_body_is_refused_at_once(
    budgets: list[IngressBudget],
) -> None:
    async def go() -> None:
        app = build_app(config=_cfg(dev_mode=False, api_keys=KEYS))
        status, _, elapsed = await asyncio.wait_for(
            _call(app, AUDIT, _stalled(b"x" * 30000)), timeout=20
        )
        assert status == 401 and elapsed < 5  # not 408 after the 10 s idle timeout
        assert budgets[-1].held == 0

    asyncio.run(go())


def test_by_default_an_unauthenticated_caller_gets_401_while_the_body_budget_is_used_up(
    budgets: list[IngressBudget],
) -> None:
    async def go() -> None:
        app = build_app(config=_cfg(dev_mode=False, api_keys=KEYS, max_inflight_body_bytes=1 << 20))
        holder = asyncio.ensure_future(_call(app, AUDIT, _stalled(b"x" * (1 << 20)), BEARER))
        await asyncio.sleep(0.2)
        assert budgets[-1].held == 1 << 20
        # Control: an authorised caller is refused because the budget is used up.
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), BEARER))[0] == 503
        assert (await _call(app, AUDIT, _whole(GOOD_BODY)))[0] == 401
        holder.cancel()
        with pytest.raises(asyncio.CancelledError):
            await holder

    asyncio.run(go())


def test_the_auth_before_body_setting_is_on_by_default_and_read_strictly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("REGAUDIT_FHE_AUTH_BEFORE_BODY", raising=False)
    assert load_config_from_env().auth_before_body is True
    for raw, expected in (("", True), ("1", True), ("0", False)):
        monkeypatch.setenv("REGAUDIT_FHE_AUTH_BEFORE_BODY", raw)
        assert load_config_from_env().auth_before_body is expected
    # A typo must not switch the check off: anything but 0 or 1 is refused at startup.
    for bad in ("true", "false", "yes", "no", "on", "off", "True", " 1", "1 ", "01", "2", "-1"):
        monkeypatch.setenv("REGAUDIT_FHE_AUTH_BEFORE_BODY", bad)
        with pytest.raises(PolicyError, match="REGAUDIT_FHE_AUTH_BEFORE_BODY"):
            load_config_from_env()


def test_auth_before_body_refuses_without_reading_or_parsing(
    budgets: list[IngressBudget],
) -> None:
    pulled = 0

    async def counting() -> dict[str, Any]:
        nonlocal pulled
        pulled += 1
        return {"type": "http.request", "body": MALFORMED, "more_body": False}

    async def go() -> None:
        app = build_app(config=_cfg(dev_mode=False, api_keys=KEYS, auth_before_body=True))
        assert (await _call(app, AUDIT, counting))[0] == 401
        assert pulled == 0  # the body was never touched
        wrong_scope = [(b"authorization", b"Bearer k-read")]
        assert (await _call(app, AUDIT, _whole(MALFORMED), wrong_scope))[0] == 403
        # Positive control: an authorised caller is served exactly as before, malformed bodies still 422.
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), BEARER))[0] == 200
        assert (await _call(app, AUDIT, _whole(MALFORMED), BEARER))[0] == 422
        assert budgets[-1].held == 0

    asyncio.run(go())


# ---------------------------------------------------------------------------
# (d) bounded 422
# ---------------------------------------------------------------------------


def test_a_schema_422_is_bounded_not_amplified() -> None:
    async def go() -> None:
        app = build_app(config=_cfg())
        body = json.dumps({**GOOD, "y_true": ["a"] * 20000}).encode()
        status, resp, _ = await _call(app, AUDIT, _whole(body))
        assert status == 422
        detail = json.loads(resp)["detail"]
        assert detail.startswith("payload does not conform to schema 'fairness.input'")
        assert "truncated" in detail
        assert len(resp) < 4096 < len(body)
        # a very long echoed value is cut too
        status, resp, _ = await _call(
            app, AUDIT, _whole(json.dumps({**GOOD, "y_true": "x" * 500_000}).encode())
        )
        assert status == 422 and len(resp) < 4096

    asyncio.run(go())


def test_a_short_schema_422_is_byte_for_byte_what_it_was() -> None:
    async def go() -> None:
        app = build_app(config=_cfg())
        status, resp, _ = await _call(
            app, AUDIT, _whole(json.dumps({**GOOD, "y_true": "x"}).encode())
        )
        assert status == 422
        detail = json.loads(resp)["detail"]
        assert detail == (
            "payload does not conform to schema 'fairness.input': y_true: 'x' is not of type 'array'"
        )

    asyncio.run(go())


def test_bounded_detail_boundaries() -> None:
    limit = server.MAX_SCHEMA_DETAIL_CHARS
    assert server._bounded_detail("a" * limit) == "a" * limit
    cut = server._bounded_detail("a" * (limit + 1))
    assert cut.startswith("a" * limit) and cut != "a" * (limit + 1) and "truncated" in cut


# ---------------------------------------------------------------------------
# (e) /v1/verify structure limits
# ---------------------------------------------------------------------------


def _envelopes() -> tuple[Any, dict[str, Any], dict[str, Any]]:
    signer = Signer.generate(issuer="acme", key_id="acme-1")
    rep = audit_fairness(
        *(np.array(GOOD[k], float) for k in ("y_true", "y_pred", "group_a", "group_b"))
    )
    v1 = envelope("fairness", rep, signer=signer).to_dict()
    v2 = envelope_v2("fairness", rep, signer=signer, deployment_id="d").to_dict()
    return signer, v1, v2


def _dump(obj: Any) -> bytes:
    return json.dumps(obj, separators=(",", ":")).encode()


def test_verify_refuses_deep_and_wide_envelopes_before_parsing_but_serves_genuine_ones() -> None:
    _, v1, v2 = _envelopes()

    async def go() -> None:
        app = build_app(config=_cfg(allow_self_signed=True))
        for env in (v1, v2):  # positive controls
            assert (await _call(app, "/v1/verify", _whole(_dump({"envelope": env}))))[0] == 200
        deep = json.loads("[" * 30 + "]" * 30)
        status, body, _ = await _call(
            app, "/v1/verify", _whole(_dump({"envelope": {**v1, "result": {"x": deep}}}))
        )
        assert status == 422 and json.loads(body) == {"detail": "malformed envelope"}
        wide = {"envelope": {**v1, "result": {"x": [1] * 70000}}}
        status, body, _ = await _call(app, "/v1/verify", _whole(_dump(wide)))
        assert status == 422 and json.loads(body) == {"detail": "malformed envelope"}
        # just inside the limits is still answered with a verdict (200), exactly as before
        near = {
            "envelope": {**v1, "result": {"x": [1] * 60000, "y": json.loads("[" * 10 + "]" * 10)}}
        }
        assert (await _call(app, "/v1/verify", _whole(_dump(near))))[0] == 200

    asyncio.run(go())


def test_verify_limits_are_configurable_and_bad_values_are_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _, v1, _ = _envelopes()

    async def go() -> None:
        app = build_app(config=_cfg(allow_self_signed=True, verify_max_json_depth=8))
        body = _dump({"envelope": {**v1, "result": {"x": json.loads("[" * 12 + "]" * 12)}}})
        assert (await _call(app, "/v1/verify", _whole(body)))[0] == 422

    asyncio.run(go())
    for name, bad in (
        ("REGAUDIT_FHE_VERIFY_MAX_JSON_DEPTH", "7"),
        ("REGAUDIT_FHE_VERIFY_MAX_ELEMENTS", "1023"),
        ("REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S", "-1"),
        ("REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S", "nan"),
        ("REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S", "1e999"),
        ("REGAUDIT_FHE_VERIFY_MAX_ELEMENTS", "12 "),
    ):
        monkeypatch.setenv(name, bad)
        with pytest.raises(PolicyError):
            load_config_from_env()
        monkeypatch.delenv(name)
    monkeypatch.setenv("REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S", "0")
    monkeypatch.setenv("REGAUDIT_FHE_AUTH_BEFORE_BODY", "1")
    cfg = load_config_from_env()
    assert cfg.body_idle_timeout_s == 0 and cfg.auth_before_body is True
    assert (cfg.verify_max_json_depth, cfg.verify_max_elements) == (16, 65536)


def test_embedding_config_values_are_validated() -> None:
    for kw in (
        {"body_idle_timeout_s": float("nan")},
        {"body_idle_timeout_s": -1.0},
        {"body_idle_timeout_s": True},
        {"verify_max_json_depth": 3},
        {"verify_max_elements": True},
        {"auth_before_body": "yes"},
    ):
        with pytest.raises(PolicyError):
            build_app(config=_cfg(**kw))


# ---------------------------------------------------------------------------
# (f) a timed-out verify keeps running (characterisation: pins the residual risk)
# ---------------------------------------------------------------------------


def _trusted_v2() -> tuple[TrustStore, bytes]:
    signer, _, v2 = _envelopes()
    store = TrustStore.from_dict(
        {
            "entries": {
                signer.key_id: {
                    "issuer": signer.issuer,
                    "public_key_pem": signer.public_key_pem(),
                    "status": "active",
                }
            }
        }
    )
    return store, _dump({"envelope": v2})


def _capture(name: str) -> tuple[logging.Logger, list[str]]:
    seen: list[str] = []

    class Capture(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            seen.append(record.getMessage())

    log = logging.getLogger(name)
    log.handlers.clear()
    log.addHandler(Capture())
    log.setLevel(logging.INFO)
    return log, seen


def test_a_verify_submitted_before_the_504_still_records_and_the_retry_is_flagged(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Documents, does not endorse: a verification SUBMITTED before the request times out runs to the end and, in
    replay ``record`` mode, records the report, so the 504 client's retry is REPLAY_DETECTED. Any change to this
    is a compatibility decision (docs/DEPLOYMENT.md, "Resource bounds"). No wall-clock race: the abandoned job
    blocks until the test has its 504, and the branch precondition (it was submitted) is asserted explicitly."""
    store, body = _trusted_v2()
    real = server.verify
    started, release, finished = threading.Event(), threading.Event(), threading.Event()

    def slow(env: Any, policy: Any) -> Any:
        if not started.is_set():  # the first (abandoned) verification only
            started.set()
            release.wait(30)
            try:
                return real(env, policy)
            finally:
                finished.set()
        return real(env, policy)

    monkeypatch.setattr(server, "verify", slow)
    log, seen = _capture("test-availability-replay-submitted")

    async def go() -> None:
        cache = InMemoryReplayCache()
        mk = lambda t: build_app(  # noqa: E731
            config=_cfg(
                trust_store=store, replay_cache=cache, replay_mode="record", request_timeout_s=t
            ),
            logger=log,
        )
        # 3 s is far above the few milliseconds the request needs to reach submission
        status, _, _ = await _call(mk(3.0), "/v1/verify", _whole(body))
        assert status == 504
        assert started.is_set(), "precondition: the verification was submitted before the 504"
        assert not cache._entries  # nothing recorded yet: the job is still blocked
        release.set()
        assert await asyncio.to_thread(finished.wait, 30)
        assert len(cache._entries) == 1  # the abandoned verification recorded the report
        status, resp, _ = await _call(mk(5.0), "/v1/verify", _whole(body))
        verdict = json.loads(resp)
        assert status == 200 and "REPLAY_DETECTED" in verdict["blocking_reasons"], verdict

    asyncio.run(go())
    assert "verify_request_abandoned" in seen


def test_a_verify_that_times_out_before_submission_records_nothing_and_the_retry_is_accepted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The other branch of "outcome unknown": when the timeout fires before the verification is submitted (here
    the request is still in its authentication dependency, which runs on a worker thread), verify() never runs,
    nothing is recorded and the retry is verified normally. This is what the earlier, timing-based test hit on a
    slow CI runner. Deterministic: the dependency outlasts the timeout, and the 504 is sent only after it returned."""
    store, body = _trusted_v2()
    real_scopes = server._check_scopes
    entered: list[str] = []
    real_verify = server.verify

    def counting_verify(env: Any, policy: Any) -> Any:
        entered.append("verify")
        return real_verify(env, policy)

    calls = [0]
    dep_done = threading.Event()

    def slow_scopes(caller: Any, scopes: Any) -> Any:
        calls[0] += 1
        if calls[0] == 1:
            time.sleep(0.6)  # longer than the 0.2 s request timeout below
            dep_done.set()
        return real_scopes(caller, scopes)

    monkeypatch.setattr(server, "verify", counting_verify)
    monkeypatch.setattr(server, "_check_scopes", slow_scopes)
    log, seen = _capture("test-availability-replay-not-submitted")

    async def go() -> None:
        cache = InMemoryReplayCache()
        mk = lambda t: build_app(  # noqa: E731
            config=_cfg(
                trust_store=store, replay_cache=cache, replay_mode="record", request_timeout_s=t
            ),
            logger=log,
        )
        status, _, _ = await _call(mk(0.2), "/v1/verify", _whole(body))
        assert status == 504
        # the 504 is sent only after the cancelled request has finished: the dependency returned, and the
        # endpoint (which submits the verification) never ran
        assert dep_done.is_set()
        assert calls[0] == 1 and entered == []  # never submitted
        assert not cache._entries
        status, resp, _ = await _call(mk(5.0), "/v1/verify", _whole(body))
        verdict = json.loads(resp)
        assert status == 200 and verdict["blocking_reasons"] == [], verdict
        assert entered == ["verify"] and len(cache._entries) == 1

    asyncio.run(go())
    assert "verify_request_abandoned" not in seen


# ---------------------------------------------------------------------------
# (f) one caller cannot take the server away from the others
# ---------------------------------------------------------------------------

VERIFY = "/v1/verify"


def _key(name: str) -> list[tuple[bytes, bytes]]:
    return [(b"authorization", b"Bearer " + name.encode())]


@pytest.mark.parametrize("path", [AUDIT, VERIFY])
def test_bodies_are_parsed_off_the_event_loop(monkeypatch: pytest.MonkeyPatch, path: str) -> None:
    seen: list[bool] = []
    real = server.loads_strict

    def spy(*args: Any, **kwargs: Any) -> Any:
        seen.append(threading.current_thread() is threading.main_thread())
        return real(*args, **kwargs)

    monkeypatch.setattr(server, "loads_strict", spy)

    async def go() -> None:
        app = build_app(config=_cfg(allow_self_signed=True))
        status, _, _ = await _call(app, path, _whole(GOOD_BODY))
        assert status == (200 if path == AUDIT else 422)

    asyncio.run(go())
    assert seen == [False]


@pytest.mark.parametrize("path", [AUDIT, VERIFY])
@pytest.mark.parametrize("auth_first", [True, False])
def test_one_key_cannot_hold_the_whole_body_budget(path: str, auth_first: bool) -> None:
    keys = {k: frozenset({"admin"}) for k in ("greedy", "other")}
    pem = Signer.generate(issuer="a", key_id="k").public_key_pem()

    async def go() -> None:
        app = build_app(
            config=_cfg(
                dev_mode=False,
                api_keys=keys,
                max_body_bytes=10_000,
                max_inflight_body_bytes=40_000,
                auth_before_body=auth_first,
                trust_store=TrustStore.from_dict(
                    {"entries": {"k": {"issuer": "a", "public_key_pem": pem, "status": "active"}}}
                ),
            )
        )
        held = [
            asyncio.ensure_future(_call(app, path, _stalled(b" " * 4_990), _key("greedy")))
            for _ in range(8)
        ]
        for _ in range(200):  # until the refusals are in: a busy machine needs longer
            await asyncio.sleep(0.05)
            if sum(t.done() for t in held) >= 6:
                break
        refused = [t.result() for t in held if t.done()]
        assert len(refused) == 6
        for status, body, _ in refused:
            assert status == 503 and json.loads(body)["reason"] == "ingress_share"
        # Everybody else is served.
        body = GOOD_BODY + b" " * 5_000
        assert (await _call(app, AUDIT, _whole(body), _key("other")))[0] == 200
        for t in held:
            t.cancel()
        await asyncio.gather(*held, return_exceptions=True)
        # The share is given back.
        assert (await _call(app, AUDIT, _whole(body), _key("greedy")))[0] == 200

    asyncio.run(go())


def test_strangers_share_one_share_when_the_body_is_read_first() -> None:
    async def go() -> None:
        app = build_app(
            config=_cfg(
                dev_mode=False,
                api_keys={"other": frozenset({"admin"})},
                max_body_bytes=10_000,
                max_inflight_body_bytes=40_000,
                auth_before_body=False,
            )
        )
        held = [
            asyncio.ensure_future(_call(app, AUDIT, _stalled(b" " * 9_990), _key(f"unknown-{n}")))
            for n in range(6)
        ]
        for _ in range(200):
            await asyncio.sleep(0.05)
            if sum(not t.done() for t in held) <= 1:
                break
        assert sum(not t.done() for t in held) == 1
        assert (await _call(app, AUDIT, _whole(GOOD_BODY), _key("other")))[0] == 200
        for t in held:
            t.cancel()
        await asyncio.gather(*held, return_exceptions=True)

    asyncio.run(go())


def test_the_rate_limit_applies_before_the_body_is_read() -> None:
    pulled = 0

    async def counting() -> dict[str, Any]:
        nonlocal pulled
        pulled += 1
        return {"type": "http.request", "body": GOOD_BODY, "more_body": False}

    async def go() -> None:
        app = build_app(config=_cfg(rate_limit_per_min=4))
        for _ in range(3):  # each request counts once
            assert (await _call(app, AUDIT, _whole(GOOD_BODY)))[0] == 200
        await _call(app, AUDIT, _whole(GOOD_BODY))
        assert (await _call(app, AUDIT, counting))[0] == 429
        assert pulled == 0

    asyncio.run(go())
