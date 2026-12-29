"""Several verifier processes, each with several threads, share one replay file.

POSIX drops every lock a process holds on a file as soon as the process closes any descriptor of it. A storage check that
opened and closed the replay file therefore took the lock away from a record in progress in another thread. Another
process could then record at the same time: the same report was accepted twice, and accepted records were overwritten
while ``PRAGMA integrity_check`` still said ``ok``.
"""

from __future__ import annotations

import collections
import json
import sqlite3
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from regaudit_fhe import replay
from regaudit_fhe.replay import ReplayMigrationRefused, SqliteReplayCache

pytestmark = pytest.mark.skipif(
    not sys.platform.startswith(("linux", "darwin")), reason="POSIX file locks"
)

NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)
DAY = timedelta(days=1)

PRELUDE = """
import json, sys, threading, time
from datetime import datetime, timedelta, timezone
from regaudit_fhe.replay import SqliteReplayCache
NOW, DAY = datetime(2026, 12, 1, tzinfo=timezone.utc), timedelta(days=1)
path = sys.argv[1]
"""


@pytest.fixture
def db(tmp_path: Path) -> Path:
    private = tmp_path / "private"
    private.mkdir(mode=0o700)
    return private / "replay.db"


def _python(code: str, *args: str) -> subprocess.Popen[str]:
    return subprocess.Popen(  # noqa: S603
        [sys.executable, "-W", "ignore", "-c", PRELUDE + code, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _rows(db: Path) -> list[str]:
    conn = sqlite3.connect(db)
    try:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        return sorted(r[0] for r in conn.execute("SELECT run_id FROM replay WHERE key_id = 'k'"))
    finally:
        conn.close()


def _seen(cache: SqliteReplayCache, db: Path) -> None:
    assert cache.seen("k", "never", now=NOW) is False


def _durable(cache: SqliteReplayCache, db: Path) -> None:
    assert cache.durable


def _second_cache(cache: SqliteReplayCache, db: Path) -> None:
    assert SqliteReplayCache(db, private_storage=True).durable


def _status(cache: SqliteReplayCache, db: Path) -> None:
    assert replay.replay_file_status(db)["state"] == "current"


def _migrate(cache: SqliteReplayCache, db: Path) -> None:
    # Another process may be writing at this moment, and that is refused with its own message. Ask again after it is done.
    deadline = time.monotonic() + 20
    while True:
        with pytest.raises(ReplayMigrationRefused) as refused:
            replay.migrate_replay_file(db, now=NOW, previous_policy_unknown=True)
        if "live writer" not in str(refused.value) or time.monotonic() > deadline:
            break
        time.sleep(0.05)
    assert "already at the current version" in str(refused.value)


@pytest.mark.parametrize("other_use", [_seen, _durable, _second_cache, _status, _migrate])
def test_no_other_use_of_the_file_takes_the_lock_from_a_record_in_progress(
    db: Path, monkeypatch: pytest.MonkeyPatch, other_use: Callable[[SqliteReplayCache, Path], None]
) -> None:
    cache = SqliteReplayCache(db, private_storage=True)
    real = cache._connect
    before_insert, go_on = threading.Event(), threading.Event()
    result: dict[str, Any] = {}

    def slow_connect() -> sqlite3.Connection:
        conn = real()
        if threading.current_thread() is recorder:

            def pause(statement: str) -> None:
                if statement.lstrip().startswith("INSERT INTO replay "):
                    before_insert.set()
                    go_on.wait(30)

            conn.set_trace_callback(pause)
        return conn

    monkeypatch.setattr(cache, "_connect", slow_connect)
    recorder = threading.Thread(
        target=lambda: result.update(a=cache.record("k", "mine", now=NOW, retain=DAY))
    )
    failed: list[BaseException] = []

    def use() -> None:
        try:
            other_use(cache, db)
        except BaseException as exc:
            failed.append(exc)

    user = threading.Thread(target=use)
    recorder.start()
    try:
        assert before_insert.wait(20)
        user.start()
        user.join(1.0)  # it may finish, or wait until the record is done
        other = _python(
            "import sqlite3\n"
            "conn = sqlite3.connect(path, timeout=0.5, isolation_level=None)\n"
            "try:\n"
            "    conn.execute('BEGIN IMMEDIATE'); print('NOT LOCKED')\n"
            "except sqlite3.OperationalError as exc:\n"
            "    print(exc)\n",
            str(db),
        )
        out, err = other.communicate(timeout=60)
        assert out.strip() == "database is locked", err
        # The same through the public class: it waits for the lock, and then nothing is lost.
        other = _python(
            "cache = SqliteReplayCache(path, private_storage=True)\n"
            "print('ready', flush=True)\n"
            "print(json.dumps([cache.record('k', r, now=NOW, retain=DAY) for r in ('mine', 'other1', 'other2')]))\n",
            str(db),
        )
        time.sleep(1.0)
    finally:
        go_on.set()
        recorder.join(30)
        user.join(30)
    assert failed == [] and not user.is_alive()
    out, err = other.communicate(timeout=60)
    assert result == {"a": True}
    assert json.loads(out.splitlines()[-1]) == [False, True, True], err
    assert _rows(db) == ["mine", "other1", "other2"]


STRESS = """
ids, threads, start = json.loads(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
accepted, errors = [], []
def run():
    time.sleep(max(0.0, start - time.time()))
    try:
        cache = SqliteReplayCache(path, private_storage=True)
    except Exception as exc:
        errors.append(repr(exc)); return
    for i in ids:
        try:
            cache.seen("k", "never", now=NOW)
            if cache.record("k", i, now=NOW, retain=DAY):
                accepted.append(i)
        except Exception as exc:
            errors.append(repr(exc))
workers = [threading.Thread(target=run) for _ in range(threads)]
[w.start() for w in workers]; [w.join() for w in workers]
print(json.dumps([accepted, errors]))
"""


@pytest.mark.parametrize("old_rows", [0, 60_000])
def test_every_report_is_accepted_once_and_stays_recorded(db: Path, old_rows: int) -> None:
    """With 0 rows the file does not exist yet, so the processes also race to create it."""
    if old_rows:
        SqliteReplayCache(db, private_storage=True)
        conn = sqlite3.connect(db)
        conn.executemany(
            "INSERT INTO replay (key_id, run_id, expires_at) VALUES ('old', ?, 9e9)",
            ((str(i),) for i in range(old_rows)),
        )
        conn.commit()
        conn.close()
    ids = [f"r{i:03}" for i in range(40)]
    start = str(time.time() + 2.0)
    procs = [_python(STRESS, str(db), json.dumps(ids), "3", start) for _ in range(3)]
    accepted: collections.Counter[str] = collections.Counter()
    for proc in procs:
        out, err = proc.communicate(timeout=240)
        assert proc.returncode == 0, err
        got, errors = json.loads(out)
        assert errors == []
        accepted.update(got)
    assert accepted == collections.Counter(ids)
    assert _rows(db) == ids


def test_nothing_opens_the_file_outside_sqlite_once_it_exists(db: Path) -> None:
    """sqlite's own opens raise no ``open`` audit event, so any event for this path is a descriptor of ours."""
    proc = _python(
        "SqliteReplayCache(path, private_storage=True)\n"
        "opened = []\n"
        "sys.addaudithook(lambda name, args: opened.append(args[0]) if name == 'open' and str(args[0]) == path else None)\n"
        "cache = SqliteReplayCache(path)\n"
        "cache.enforce_private_storage()\n"
        "assert cache.durable and cache.record('k', 'r', now=NOW, retain=DAY) and cache.seen('k', 'r', now=NOW)\n"
        "cache.bind_max_age(DAY, persist=True); cache.adopt_fixed_history_window(now=NOW); cache.history_cutover()\n"
        "print(len(opened))\n",
        str(db),
    )
    out, err = proc.communicate(timeout=60)
    # One attempt: creating a file that already exists, which fails and leaves nothing to close.
    assert out.strip() == "1", err


def test_only_one_connection_of_a_process_is_open_at_a_time(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Side by side, sqlite's own opens and closes still lost records of other processes now and then."""
    before = sys.getswitchinterval()
    now_open, most = 0, 0
    count = threading.Lock()

    class Counted(sqlite3.Connection):
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            nonlocal now_open, most
            super().__init__(*args, **kwargs)
            with count:
                now_open += 1
                most = max(most, now_open)

        def close(self) -> None:
            nonlocal now_open
            with count:
                now_open -= 1
            super().close()

    real = sqlite3.connect
    monkeypatch.setattr(
        replay.sqlite3, "connect", lambda *a, **k: real(*a, **{**k, "factory": Counted})
    )

    def use(name: str) -> None:
        for i in range(30):
            cache = SqliteReplayCache(db, private_storage=True)
            cache.bind_max_age(DAY, persist=True)
            cache.history_cutover()
            cache.seen("k", "never", now=NOW)
            cache.record("k", f"{name}-{i}", now=NOW, retain=DAY)
            replay.replay_file_status(db)

    sys.setswitchinterval(1e-5)
    try:
        threads = [threading.Thread(target=use, args=(str(n),)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
    finally:
        sys.setswitchinterval(before)
    assert (now_open, most) == (0, 1)
    monkeypatch.undo()
    assert len(_rows(db)) == 120


def test_an_exception_from_a_signal_handler_does_not_block_later_calls(db: Path) -> None:
    proc = _python(
        "import signal\n"
        "class Stop(BaseException): pass\n"
        "armed = []\n"
        "def stop(*_):\n"
        "    if armed: raise Stop\n"
        "signal.signal(signal.SIGALRM, stop)\n"
        "cache, n, end = SqliteReplayCache(path, private_storage=True), 0, time.time() + 4\n"
        "while time.time() < end:\n"
        "    try:\n"
        "        armed.append(1)\n"
        "        signal.setitimer(signal.ITIMER_REAL, 0.0002 + (n % 17) * 0.00011)\n"
        "        cache.record('k', str(n), now=NOW, retain=DAY)\n"
        "        signal.setitimer(signal.ITIMER_REAL, 0)\n"
        "        armed.clear()\n"
        "    except Stop:\n"
        "        armed.clear()\n"
        "    n += 1\n"
        "signal.signal(signal.SIGALRM, signal.SIG_IGN)\n"
        "done = []\n"
        "t = threading.Thread(target=lambda: done.append(cache.record('k', 'last', now=NOW, retain=DAY)), daemon=True)\n"
        "t.start(); t.join(8); print(done, flush=True)\n",
        str(db),
    )
    out, err = proc.communicate(timeout=60)
    assert out.strip() == "[True]", err


def _held_almost_always(db: Path) -> subprocess.Popen[str]:
    """Another process that holds the write lock, except for 3 ms after every 150 ms."""
    holder = _python(
        "import sqlite3\n"
        "conn = sqlite3.connect(path, timeout=30, isolation_level=None)\n"
        "conn.execute('BEGIN IMMEDIATE'); print('ready', flush=True)\n"
        "while True:\n"
        "    time.sleep(0.15); conn.execute('COMMIT')\n"
        "    time.sleep(0.003); conn.execute('BEGIN IMMEDIATE')\n",
        str(db),
    )
    assert holder.stdout is not None
    assert holder.stdout.readline() == "ready\n"
    return holder


def test_a_record_gets_its_turn_when_the_lock_is_free_only_for_moments(db: Path) -> None:
    cache = SqliteReplayCache(db, private_storage=True)
    holder = _held_almost_always(db)
    try:
        got = [cache.record("k", str(n), now=NOW, retain=DAY) for n in range(20)]
    finally:
        holder.kill()
        holder.communicate(timeout=30)
    assert got == [True] * 20
    assert _rows(db) == sorted(str(n) for n in range(20))


def test_a_lock_that_is_never_released_is_refused_after_the_wait(
    db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cache = SqliteReplayCache(db, private_storage=True)
    monkeypatch.setattr(replay, "_LOCK_WAIT_S", 0.5)
    holder = sqlite3.connect(db, isolation_level=None)
    try:
        holder.execute("BEGIN IMMEDIATE")
        start = time.monotonic()
        with pytest.raises(replay.ReplayStateError, match="database is locked"):
            cache.record("k", "a", now=NOW, retain=DAY)
        assert time.monotonic() - start >= 0.5
        holder.execute("ROLLBACK")
    finally:
        holder.close()
    assert _rows(db) == []
    assert cache.record("k", "a", now=NOW, retain=DAY) is True


def test_a_commit_waits_for_a_reader_and_is_not_repeated(db: Path) -> None:
    cache = SqliteReplayCache(db, private_storage=True)
    reader = sqlite3.connect(db, isolation_level=None, check_same_thread=False)
    try:
        reader.execute("BEGIN")
        reader.execute("SELECT COUNT(*) FROM replay").fetchone()
        done = threading.Timer(0.7, lambda: reader.execute("COMMIT"))
        done.start()
        assert cache.record("k", "a", now=NOW, retain=DAY) is True
        done.join(30)
    finally:
        reader.close()
    assert _rows(db) == ["a"]


def test_forking_while_other_threads_record_leaves_the_child_able_to_record(db: Path) -> None:
    proc = _python(
        "import os, warnings\n"
        "cache, stop, codes = SqliteReplayCache(path, private_storage=True), [], []\n"
        "def work(name):\n"
        "    i = 0\n"
        "    while not stop:\n"
        "        cache.record('k', f'{name}-{i}', now=NOW, retain=DAY); i += 1\n"
        "threads = [threading.Thread(target=work, args=(n,)) for n in 'ab']\n"
        "[t.start() for t in threads]\n"
        "for n in range(15):\n"
        "    pid = os.fork()\n"
        "    if pid == 0:\n"
        "        ok = False\n"
        "        try:\n"
        "            ok = cache.record('k', f'child-{n}', now=NOW, retain=DAY)\n"
        "        finally:\n"
        "            os._exit(0 if ok else 1)\n"
        "    end = time.time() + 20\n"
        "    done = (0, 0)\n"
        "    while done[0] == 0 and time.time() < end:\n"
        "        done = os.waitpid(pid, os.WNOHANG); time.sleep(0.01)\n"
        "    if done[0] == 0:\n"
        "        os.kill(pid, 9); os.waitpid(pid, 0); codes.append('hung')\n"
        "    else:\n"
        "        codes.append(os.waitstatus_to_exitcode(done[1]))\n"
        "stop.append(1); [t.join() for t in threads]; print(codes, flush=True)\n",
        str(db),
    )
    out, err = proc.communicate(timeout=360)
    assert json.loads(out.replace("'", '"')) == [0] * 15, err
    assert len([r for r in _rows(db) if r.startswith("child-")]) == 15


def test_a_forked_child_can_use_the_file_while_the_parent_has_it_open(db: Path) -> None:
    proc = _python(
        "import os, warnings\n"
        "cache = SqliteReplayCache(path, private_storage=True); held = cache._connect()\n"
        "pid = os.fork()\n"
        "if pid == 0:\n"
        "    os._exit(0 if cache.record('k', 'child', now=NOW, retain=DAY) else 1)\n"
        "code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])\n"
        "print(code, cache.record('k', 'child', now=NOW, retain=DAY))\n",
        str(db),
    )
    out, err = proc.communicate(timeout=60)
    assert out.strip() == "0 False", err
