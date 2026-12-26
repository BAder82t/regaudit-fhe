"""Local file helpers for writing a trust store: an advisory lock and a durable atomic replace.

The lock is ``flock`` on the directory that holds the store, so no lock file is created and the store's on-disk format is
unchanged. It is advisory: it orders cooperating ``regaudit-fhe`` processes on one local filesystem. It does not stop
another program, the same account or an administrator, and ``flock`` may not be honoured on a network filesystem.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import contextlib
import os
import stat
import tempfile
import time
from collections.abc import Iterator
from pathlib import Path

NEW_STORE_MODE = 0o600
_MAX_REPOINTED = 20
# An edit takes well under a second. Another account that can read the directory can hold the lock for as long as it likes.
LOCK_WAIT_S = 30.0


class StoreLockError(OSError):
    """The advisory lock could not be taken (or this platform cannot take it). Nothing was read or written."""


class DurabilityNotConfirmed(OSError):
    """The new content is in place and visible, but a later sync failed, so it is not confirmed durable.

    Only raised after ``os.replace`` succeeded (or while re-syncing a store that is already in place). The old content is
    gone from the path; a power loss before the next successful sync could bring it back.
    """


class StoreChangedError(OSError):
    """What was read is not what the locked directory holds now, or the path leads elsewhere. Nothing was replaced."""


class LockedPath(str):
    """The path of the real store file, with the descriptor of the locked directory that holds it.

    The path alone is not enough: the directory can be renamed away and another one put in its place while the lock is
    held. ``None`` means that the directory did not exist, so nothing is locked and nothing may be written.
    """

    __slots__ = ("directory_fd",)
    directory_fd: int | None

    def __new__(cls, path: str, directory_fd: int | None) -> LockedPath:
        self = super().__new__(cls, path)
        self.directory_fd = directory_fd
        return self

    def put(self, tmp: str, base: bytes | None, *, backup: tuple[str, str] | None = None) -> None:
        """Move ``tmp`` over the store, if the locked directory still holds ``base`` (``None``: no store).

        ``backup`` is another temp file and the suffix of its name, moved into place first. Everything goes through the
        descriptor, so the file that is compared and replaced is in the locked directory, whatever the path leads to
        by now.
        """
        fd, name = self._directory(), os.path.basename(self)
        if self._current(fd, name) != base:
            raise StoreChangedError("the trust store changed while this edit was prepared; retry")
        if backup is not None:
            os.replace(backup[0], name + backup[1], dst_dir_fd=fd)
        os.replace(tmp, name, dst_dir_fd=fd)

    def confirm(self) -> None:
        """Check that the path still leads to the locked directory, and sync that."""
        try:
            self._directory()
        except OSError as exc:
            raise DurabilityNotConfirmed(str(exc)) from exc
        sync_directory(os.path.dirname(self))

    def _directory(self) -> int:
        fd = self.directory_fd
        if fd is None:
            raise StoreChangedError(
                "the directory of the store was missing when this edit began; retry"
            )
        try:
            same = os.path.samestat(os.stat(os.path.dirname(self)), os.fstat(fd))
        except FileNotFoundError:
            same = False
        if not same:
            raise StoreChangedError(
                "the directory of the store was replaced during this edit; retry"
            )
        return fd

    @staticmethod
    def _current(directory_fd: int, name: str) -> bytes | None:
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        try:
            fd = os.open(name, flags, dir_fd=directory_fd)
        except FileNotFoundError:
            return None
        with os.fdopen(fd, "rb") as handle:
            return handle.read()


def _take_lock(fd: int, deadline: float, directory: str) -> None:
    import fcntl

    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError as exc:
            if time.monotonic() >= deadline:
                raise StoreLockError(
                    f"another program has held the lock on {directory!r} for {LOCK_WAIT_S:g} seconds, so nothing was "
                    "changed. If no other edit is running, another account may hold it: keep the store in a directory "
                    "that only you can open (chmod 700)"
                ) from exc
            time.sleep(0.05)


@contextlib.contextmanager
def store_lock(path: str | Path) -> Iterator[LockedPath]:
    """Hold an exclusive advisory lock on the store's directory for the read-modify-write.

    That is the directory of the real file, so two edits that reach one store by different names wait for each other.
    Yields the path of the real file. **Read and write only that path**: a link in ``path`` may lead to another store by
    the time the lock is granted, and that store is not locked. A link that changed during the wait is followed again.

    A directory that does not exist is not locked, and :meth:`LockedPath.put` then refuses to write. Any other failure to lock,
    including a platform without ``flock``, raises ``StoreLockError`` so the caller refuses to write (never fail-open).
    Errors from the body are not wrapped.
    """
    try:
        import fcntl  # noqa: F401 - only whether it exists
    except ImportError as exc:
        raise StoreLockError(
            "this platform has no flock; the trust store cannot be edited safely here"
        ) from exc
    deadline = time.monotonic() + LOCK_WAIT_S
    for _ in range(_MAX_REPOINTED):
        try:
            real = os.path.realpath(path)
            fd = os.open(os.path.dirname(real), os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        except (FileNotFoundError, NotADirectoryError):
            yield LockedPath(os.fspath(path), None)
            return
        except OSError as exc:
            raise StoreLockError(str(exc)) from exc
        try:
            try:
                _take_lock(fd, deadline, os.path.dirname(real))
                same = os.path.realpath(path) == real and os.path.samestat(
                    os.stat(os.path.dirname(real)), os.fstat(fd)
                )
            except StoreLockError:
                raise
            except OSError as exc:
                raise StoreLockError(str(exc)) from exc
            if same:
                yield LockedPath(real, fd)
                return
        finally:
            os.close(fd)  # closing releases the lock
    raise StoreLockError("the path keeps leading to another directory")


def sync_directory(directory: str | Path) -> None:
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        raise DurabilityNotConfirmed(str(exc)) from exc


def sync_store(path: str | Path) -> None:
    """``fsync`` an in-place store and its directory. Raises ``DurabilityNotConfirmed`` if either fails."""
    target = Path(path)
    try:
        fd = os.open(target, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError as exc:
        raise DurabilityNotConfirmed(str(exc)) from exc
    sync_directory(target.parent if str(target.parent) else Path("."))


def write_store_atomic(path: str | Path, data: bytes, *, base: bytes | None = None) -> None:
    """Replace ``path`` with ``data``: temp file in the same directory, fsync, mode, ``os.replace``, directory fsync.

    A new store is created with mode 0600 whatever the umask. An existing store keeps the permission bits it has; they
    are neither widened nor narrowed. Any failure before ``os.replace`` raises ``OSError``, leaves the old file as it
    was and removes the temp file. A failure of the directory open or ``fsync`` after ``os.replace`` raises
    ``DurabilityNotConfirmed``: the new content is in place.

    With a path from :func:`store_lock`, ``base`` is the content that the edit started from (``None``: no store). If the
    locked directory holds anything else by now, nothing is replaced.
    """
    target = Path(path)
    directory = target.parent if str(target.parent) else Path(".")
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except FileNotFoundError:
        mode = NEW_STORE_MODE
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".trust-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp, mode)
        if isinstance(path, LockedPath):
            path.put(tmp, base)
        else:
            os.replace(tmp, target)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    if isinstance(path, LockedPath):
        path.confirm()
    else:
        sync_directory(directory)
