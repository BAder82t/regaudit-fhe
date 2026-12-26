"""Read a private Ed25519 signing key from disk. Used by the command line and by the HTTP server.

Both follow the same rules for the key file and its passphrase. The server also asks that no other account can change
the folders on the way to a file (``private_storage``), because it reads the key without anyone watching.

No message here contains a key, a passphrase or any other file content.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import os
import stat

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ._storage_policy import file_problem, platform_problem, resolve_file, secret_acl_problem

ENCRYPTED_PEM = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
# The header of an encrypted key in OpenSSL's traditional (pre-PKCS#8) format. Such a key is never Ed25519.
TRADITIONAL_ENCRYPTED_PEM = b"Proc-Type: 4,ENCRYPTED"
MAX_PASSPHRASE_FILE_BYTES = 4096
MAX_KEY_FILE_BYTES = 64 * 1024


class KeyFileError(ValueError):
    """The key cannot be used. ``reason`` is one of the constants below; ``cause`` is an exception class name."""

    def __init__(self, reason: str, cause: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.cause = cause


IS_ENCRYPTED = "the key is encrypted and no passphrase was given"
NOT_ENCRYPTED = "the key is not encrypted, but a passphrase was given"
NOT_A_KEY = "the file is not an unencrypted Ed25519 private key (PEM)"
CANNOT_DECRYPT = "wrong passphrase, or the file is damaged"
NOT_ED25519 = "the key is not an Ed25519 private key"


def is_encrypted(pem: bytes) -> bool:
    return ENCRYPTED_PEM in pem or TRADITIONAL_ENCRYPTED_PEM in pem


def open_private_key(pem: bytes, passphrase: bytes | None) -> Ed25519PrivateKey:
    """The key in ``pem``. A passphrase must be given if, and only if, the key is encrypted."""
    encrypted = is_encrypted(pem)
    if encrypted and passphrase is None:
        raise KeyFileError(IS_ENCRYPTED)
    if not encrypted and passphrase is not None:
        raise KeyFileError(NOT_ENCRYPTED)
    try:
        key = serialization.load_pem_private_key(pem, password=passphrase)
    except Exception as exc:  # also UnsupportedAlgorithm, which is not a ValueError
        reason = CANNOT_DECRYPT if encrypted else NOT_A_KEY
        raise KeyFileError(reason, type(exc).__name__) from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyFileError(NOT_ED25519 if encrypted else NOT_A_KEY, "TypeError")
    return key


def read_private_file(
    path: str, limit: int | None = None, *, private_storage: bool = False
) -> bytes:
    """The bytes of a private file that other local users cannot read (like ssh does).

    The file is opened once and the checks run on what was opened, so a file swapped in between a check and
    the read is never used. A symlink is followed and its target is checked. A regular file or a pipe (as
    from ``<(command)``) is read; a directory, device or socket is refused. The open does not wait for a
    writer, so a named FIFO that nobody writes to reads as empty instead of blocking. At most ``limit``
    bytes are read when one is given.

    ``private_storage`` asks for more: a regular file that we own, with one name, that no other account can read,
    change or replace, also through an access control list. It covers every folder and link on the way to the file.
    """
    target = path
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    if private_storage:
        problem = platform_problem()
        if problem is None:
            problem, target = resolve_file(path)
        if problem is not None:
            raise OSError(problem)
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(target, flags)
    try:
        info = os.fstat(fd)
        if not (stat.S_ISREG(info.st_mode) or stat.S_ISFIFO(info.st_mode)):
            raise OSError(f"{path!r} is not a regular file or a pipe")
        mode = stat.S_IMODE(info.st_mode)
        if os.name == "posix" and mode & 0o077:
            raise OSError(
                f"permissions {mode:04o} are too open; run: chmod 600 {path}. If another account could have read "
                "the key, make a new one"
            )
        if private_storage:
            problem = file_problem(info) or secret_acl_problem("the file", fd)
            if problem is not None:
                raise OSError(problem)
        if stat.S_ISFIFO(info.st_mode):
            import fcntl  # POSIX only, like FIFOs

            # Read a pipe in blocking mode so data still being written is waited for. With no writer the
            # read returns end-of-file at once.
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read() if limit is None else handle.read(limit)
    finally:
        os.close(fd)
