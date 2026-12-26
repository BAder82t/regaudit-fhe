"""The long-lived signing key of the HTTP server (opt-in, docs/DEPLOYMENT.md "Signing with a real key").

The server signs whatever an authorised caller asks it to compute. A report shows that the holder of the key issued the
result. It does not show that the inputs were real.

Nothing here falls back to a generated key. A key that cannot be used is a startup error (:class:`PolicyError`), and a
signature that cannot be made is a :class:`SignerUnavailable`.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import math
import os
import threading
import time
from collections.abc import Mapping, Sequence
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from ._key_file import PassphraseError, passphrase_from_text
from ._keys import load_ed25519_public_key
from ._signing_key import (
    IS_ENCRYPTED,
    MAX_KEY_FILE_BYTES,
    MAX_PASSPHRASE_FILE_BYTES,
    NOT_ENCRYPTED,
    KeyFileError,
    is_encrypted,
    open_private_key,
    read_private_file,
)
from .report_v2 import envelope_v2
from .reports import KeyProvider, Signer
from .verification import PolicyError

KEY = "REGAUDIT_FHE_SIGNING_KEY"
PASSPHRASE_FILE = "REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE"  # noqa: S105 - a variable name
KEY_ID = "REGAUDIT_FHE_SIGNING_KEY_ID"
ISSUER = "REGAUDIT_FHE_SIGNING_ISSUER"
DEPLOYMENT_ID = "REGAUDIT_FHE_SIGNING_DEPLOYMENT_ID"
AUDIENCE = "REGAUDIT_FHE_SIGNING_AUDIENCE"
REQUIRED = (KEY, KEY_ID, ISSUER, DEPLOYMENT_ID)

# Signed once at startup to see that the signer works. A report signature covers bytes that start with
# ``regaudit-fhe/report/v2/sign``, or for v1 with ``{``, so this signature fits no report.
STARTUP_CHECK = b"regaudit-fhe/server/startup-check\x00"


class SignerUnavailable(RuntimeError):
    """No signature could be made. ``reason`` is a fixed word or an exception class name, never exception text."""

    def __init__(self, reason: str) -> None:
        super().__init__("the report could not be signed")
        self.reason = reason


def signing_settings(env: Mapping[str, str] | None = None) -> dict[str, Any]:
    """The ``ServerConfig`` fields for signing, or ``{}`` when no signing setting is present."""
    env = os.environ if env is None else env
    given = {name for name in (*REQUIRED, PASSPHRASE_FILE, AUDIENCE) if env.get(name, "") != ""}
    if not given:
        return {}
    missing = [name for name in REQUIRED if name not in given]
    if missing:
        raise PolicyError(
            f"signing reports needs all of {', '.join(REQUIRED)}; missing {', '.join(missing)}"
        )
    path = env[KEY]
    try:
        pem = read_private_file(path, MAX_KEY_FILE_BYTES + 1, private_storage=True)
    except (OSError, ValueError) as exc:  # ValueError: a null byte in the path
        raise PolicyError(f"{KEY}: cannot use {path!r}: {exc}") from exc
    if len(pem) > MAX_KEY_FILE_BYTES:
        raise PolicyError(f"{KEY}: {path!r} is too large for a key file")
    try:
        private_key = open_private_key(pem, _passphrase(env.get(PASSPHRASE_FILE, "")))
    except KeyFileError as exc:
        hint = {
            IS_ENCRYPTED: f"; set {PASSPHRASE_FILE}",
            NOT_ENCRYPTED: f"; unset {PASSPHRASE_FILE} or use an encrypted key",
        }.get(exc.reason, "")
        raise PolicyError(f"{KEY}: cannot use {path!r}: {exc.reason}{hint}") from exc
    audience = env.get(AUDIENCE, "")
    names = tuple(name.strip() for name in audience.split(",")) if audience != "" else ()
    if any(not name for name in names):
        raise PolicyError(f"{AUDIENCE} must be verifier names separated by single commas")
    return {
        "signer": Signer(
            issuer=env[ISSUER],
            key_id=env[KEY_ID],
            private_key=private_key,
            public_key=private_key.public_key(),
        ),
        "signing_deployment_id": env[DEPLOYMENT_ID],
        "signing_audience": names,
        "signing_key_unencrypted": not is_encrypted(pem),
    }


def _passphrase(path: str) -> bytes | None:
    if path == "":
        return None
    try:
        raw = read_private_file(path, MAX_PASSPHRASE_FILE_BYTES + 1, private_storage=True)
        return passphrase_from_text(raw, f"{PASSPHRASE_FILE} {path!r}")
    except PassphraseError as exc:
        raise PolicyError(str(exc)) from exc
    except (OSError, ValueError) as exc:
        raise PolicyError(f"{PASSPHRASE_FILE}: cannot use {path!r}: {exc}") from exc


class ServerSigner:
    """Wraps the configured :class:`KeyProvider`. It is itself a ``KeyProvider``.

    The issuer, key id and public key are read once, at startup. Every signature is checked against that public key. A
    provider that raises, answers with something else or takes longer than ``timeout_s`` gives
    :class:`SignerUnavailable`. Each call runs in its own daemon thread, at most ``slots`` at a time, so a provider that
    hangs neither holds an audit worker nor keeps the process from exiting.
    """

    def __init__(self, provider: KeyProvider, *, timeout_s: float, slots: int) -> None:
        try:
            self.issuer = provider.issuer
            self.key_id = provider.key_id
            self._public_key = load_ed25519_public_key(provider.public_key_pem())
        except Exception as exc:  # reported by class name only: the text can hold secrets
            raise PolicyError(
                f"the configured signer has no usable issuer, key id or Ed25519 public key: {type(exc).__name__}"
            ) from None
        # Written out again, so that nothing else the provider's text held can get into a report.
        self._public_pem = self._public_key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        self._provider = provider
        self._timeout_s = timeout_s
        self._slots = threading.BoundedSemaphore(slots)

    def public_key_pem(self) -> str:
        return self._public_pem

    def sign(self, body: bytes) -> bytes:
        deadline = time.monotonic() + self._timeout_s
        if not self._slots.acquire(timeout=self._timeout_s):
            raise SignerUnavailable("busy")
        answer: list[Any] = []
        error: list[str] = []
        done = threading.Event()

        def call() -> None:
            try:
                answer.append(self._provider.sign(body))
            except BaseException as exc:  # reported by class name only: the text can hold secrets
                error.append(type(exc).__name__)
            finally:
                self._slots.release()
                done.set()

        try:
            threading.Thread(target=call, name="regaudit-sign", daemon=True).start()
        except RuntimeError as exc:  # no thread could be started
            self._slots.release()
            raise SignerUnavailable("no_thread") from exc
        if not done.wait(max(0.0, deadline - time.monotonic())):
            raise SignerUnavailable("timeout")
        if error:
            raise SignerUnavailable(error[0])
        signature = answer[0]
        if not isinstance(signature, (bytes, bytearray)):
            raise SignerUnavailable("not_bytes")
        signature = bytes(signature)
        try:
            self._public_key.verify(signature, body)
        except InvalidSignature:
            raise SignerUnavailable("wrong_signature") from None
        return signature


def ready_signer(
    provider: KeyProvider | None,
    *,
    deployment_id: str | None,
    audience: Sequence[str],
    timeout_s: float,
    slots: int,
    dev_mode: bool,
    can_sign: bool,
) -> ServerSigner | None:
    """Check the signing part of a server configuration. None when signing is off; :class:`PolicyError` if unusable."""
    if provider is None:
        if deployment_id is not None or audience:
            raise PolicyError("signing_deployment_id and signing_audience need a signer")
        return None
    if dev_mode:
        raise PolicyError(
            "signing with a real key is refused in development mode, because that mode has no authentication"
        )
    if not can_sign:
        raise PolicyError(
            "a signing key is configured, but no API key has both the audit:run and the audit:sign scope"
        )
    if (
        isinstance(timeout_s, bool)
        or not isinstance(timeout_s, (int, float))
        or not math.isfinite(timeout_s)
        or not 0 < timeout_s <= 3600
    ):
        raise PolicyError("signing_timeout_s must be a number of seconds above 0 and at most 3600")
    if not isinstance(audience, (list, tuple)):
        raise PolicyError("signing_audience must be a list of verifier names")
    signer = ServerSigner(provider, timeout_s=timeout_s, slots=slots)
    for what, name in (
        ("issuer", signer.issuer),
        ("key id", signer.key_id),
        ("deployment id", deployment_id),
        *(("audience", name) for name in audience),
    ):
        # A stray space or line ending would be signed as part of the name, and no verifier would match it.
        if not isinstance(name, str) or not name or name != name.strip():
            raise PolicyError(
                f"signing reports needs a {what} that is text without spaces at the ends"
            )
    assert isinstance(deployment_id, str)
    # Are the names ones a report can carry? Built with a key that is thrown away, and so is the report.
    try:
        envelope_v2(
            "drift",
            {},
            signer=Signer.generate(issuer=signer.issuer, key_id=signer.key_id),
            deployment_id=deployment_id,
            audience=list(audience) or None,
        )
    except Exception as exc:
        raise PolicyError(
            f"the signing issuer, key id, deployment id or audience cannot be used in a report: {exc}"
        ) from exc
    try:
        signer.sign(STARTUP_CHECK)
    except SignerUnavailable as exc:
        raise PolicyError(f"the configured signer did not sign at startup: {exc.reason}") from exc
    return signer
