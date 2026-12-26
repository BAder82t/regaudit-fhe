"""regaudit-fhe command-line interface.

Usage examples:

    regaudit-fhe audit fairness --input fairness.json --output report.json
    regaudit-fhe audit drift   --input drift.json
    regaudit-fhe verify        --input report.json

Each primitive's input JSON shape is echoed by ``regaudit-fhe audit <primitive> --schema``;
the full JSON Schemas are listed by ``regaudit-fhe schema --list``.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import math
import os
import stat
import sys
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import numpy as np
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import (
    audit_calibration,
    audit_concordance,
    audit_disagreement,
    audit_drift,
    audit_fairness,
    audit_provenance,
    claim_labels,
)
from ._key_file import PassphraseError, encrypted_pkcs8_pem, passphrase_from_text
from ._keys import load_ed25519_public_key, spki_fingerprint
from ._limits import active_limits, check_primitive_cost
from ._storage_policy import acl_problem, file_problem, platform_problem, resolve_file
from ._store_write import (
    DurabilityNotConfirmed,
    LockedPath,
    StoreLockError,
    store_lock,
    sync_store,
    write_store_atomic,
)
from ._trust_lifecycle import (
    LOCAL_NOTICE,
    SCOPE_NOTICE,
    LifecycleRefused,
    MigrationRefused,
    status_rows,
)
from ._trust_lifecycle import migrate as migrate_store_file
from ._trust_lifecycle import retire as retire_key
from ._trust_lifecycle import revoke as revoke_key
from ._trust_lifecycle import scope as scope_key
from ._verification_response import response_v2
from .canonical import MAX_INPUT_BYTES, CanonicalError, loads_strict
from .replay import (
    ReplayMigrationRefused,
    ReplayStateError,
    SqliteReplayCache,
    migrate_replay_file,
    replay_file_status,
)
from .report_v2 import AuditEnvelopeV2, EnvelopeFormatError, envelope_v2, parse_envelope_strict
from .reports import AuditEnvelope, Signer, commitments_for, envelope
from .schemas import SchemaError, list_schemas, load_schema, validate_input
from .trust import (
    _PRIMITIVE_NAMES,
    TrustStore,
    TrustStoreError,
    store_file_problem,
    store_location_problem,
    store_storage_problem,
)
from .verification import (
    PROFILES,
    PolicyError,
    VerificationPolicy,
    VerificationUnavailable,
    verify,
)

PRIMITIVES = {
    "fairness",
    "provenance",
    "concordance",
    "calibration",
    "drift",
    "disagreement",
}


SCHEMAS: dict[str, dict[str, Any]] = {
    "fairness": {
        "y_true": "[float]  binary outcome labels",
        "y_pred": "[float]  binary model predictions",
        "group_a": "[float]  protected-group A indicator (0/1)",
        "group_b": "[float]  protected-group B indicator (0/1)",
        "threshold": "float (optional, default 0.1)",
    },
    "provenance": {
        "attributions": "[float]  per-row influence/attribution magnitudes",
        "row_ids": "[int]    per-row training-data identifier",
        "n_buckets": "int     number of provenance buckets",
        "k": "int     top-K bucket count",
    },
    "concordance": {
        "risk": "[float]  risk-prediction scores",
        "time": "[float]  observed times",
        "event": "[float]  event indicators (0/1)",
    },
    "calibration": {
        "scores": "[float]  per-class non-conformity scores",
        "quantiles": "[float]  per-class calibration quantile thresholds",
    },
    "drift": {
        "p": "[float]  reference histogram",
        "q": "[float]  current histogram",
        "drift_threshold": "float (optional, default 0.05)",
    },
    "disagreement": {
        "model_polynomials": "[[a0, a1, a2, a3]]  per-model deg-3 surrogate",
        "test_input": "[float]  encrypted test input vector",
        "threshold": "float (optional, default 0.05)",
    },
}


def _run_primitive(primitive: str, payload: dict[str, Any]) -> Any:
    # Before schema validation and before any allocation: the same cost limits the server applies, so
    # the CLI and library path cannot reach an excessive allocation either.
    check_primitive_cost(primitive, payload, active_limits())
    validate_input(primitive, payload)
    if primitive == "fairness":
        return audit_fairness(
            np.asarray(payload["y_true"], dtype=float),
            np.asarray(payload["y_pred"], dtype=float),
            np.asarray(payload["group_a"], dtype=float),
            np.asarray(payload["group_b"], dtype=float),
            threshold=payload.get("threshold", 0.1),
        )
    if primitive == "provenance":
        return audit_provenance(
            np.asarray(payload["attributions"], dtype=float),
            np.asarray(payload["row_ids"], dtype=np.int64),
            int(payload["n_buckets"]),
            int(payload["k"]),
        )
    if primitive == "concordance":
        return audit_concordance(
            np.asarray(payload["risk"], dtype=float),
            np.asarray(payload["time"], dtype=float),
            np.asarray(payload["event"], dtype=float),
        )
    if primitive == "calibration":
        return audit_calibration(
            np.asarray(payload["scores"], dtype=float),
            np.asarray(payload["quantiles"], dtype=float),
        )
    if primitive == "drift":
        return audit_drift(
            np.asarray(payload["p"], dtype=float),
            np.asarray(payload["q"], dtype=float),
            drift_threshold=payload.get("drift_threshold", 0.05),
        )
    if primitive == "disagreement":
        return audit_disagreement(
            payload["model_polynomials"],
            np.asarray(payload["test_input"], dtype=float),
            threshold=payload.get("threshold", 0.05),
        )
    raise ValueError(f"unknown primitive {primitive!r}")


def _audit_dispatch(primitive: str, payload: dict[str, Any]) -> AuditEnvelope:
    """Run a primitive and wrap it in a report.v1 signed with an ephemeral key (legacy path)."""
    return envelope(primitive, _run_primitive(primitive, payload))


_EPHEMERAL_NOTE = (
    "note: this report.v1 is signed with an ephemeral key generated for this run, so it can "
    "only ever verify as SELF_SIGNED_ONLY. To issue a report a verifier can trust, sign with "
    "a long-lived key through the library (regaudit_fhe.envelope_v2); see "
    "examples/strict_verification_quickstart.py.\n"
)


def _cmd_audit(args: argparse.Namespace) -> int:
    if args.schema:
        print(json.dumps(SCHEMAS[args.primitive], indent=2))
        return 0
    if not args.input:
        sys.stderr.write(
            f"regaudit-fhe audit {args.primitive}: --input FILE is required "
            f"(see 'regaudit-fhe audit {args.primitive} --schema' for its shape)\n"
        )
        return 2
    try:
        payload = json.loads(Path(args.input).read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError) as exc:
        sys.stderr.write(f"cannot read {args.input!r}: {exc}\n")
        return 2
    except (ValueError, RecursionError) as exc:
        sys.stderr.write(f"{args.input!r} is not valid JSON: {exc}\n")
        return 2
    if not isinstance(payload, dict):
        sys.stderr.write(
            f"input rejected: {args.input!r} must contain a JSON object, "
            f"not {type(payload).__name__}\n"
        )
        return 2
    signing = _signing_args(args)
    if isinstance(signing, int):
        return signing
    try:
        env: AuditEnvelope | AuditEnvelopeV2
        if signing is None:
            env = _audit_dispatch(args.primitive, payload)
        else:
            env = envelope_v2(
                args.primitive,
                _run_primitive(args.primitive, payload),
                signer=signing,
                deployment_id=args.deployment_id,
                audience=args.audience or None,
                input_commitments=commitments_for(payload),
            )
    except SchemaError as exc:
        sys.stderr.write(f"input rejected: {exc}\n")
        return 2
    except ValueError as exc:  # e.g. mismatched vector lengths, non-finite values
        sys.stderr.write(f"input rejected: {exc}\n")
        return 2
    out = env.to_json()
    if args.output:
        try:
            Path(args.output).write_text(out + "\n")
        except OSError as exc:
            sys.stderr.write(f"cannot write {args.output!r}: {exc}\n")
            return 2
    else:
        sys.stdout.write(out + "\n")
    if signing is None:
        sys.stderr.write(_EPHEMERAL_NOTE)
    else:
        sys.stderr.write(
            f"signed report.v2 as key_id {signing.key_id!r} (issuer {signing.issuer!r}). "
            "It verifies as TRUSTED only for a verifier whose own trust store enrols this key: "
            "regaudit-fhe verify --input REPORT --trusted-keys STORE\n"
        )
    return 0


ENCRYPTED_PEM = b"-----BEGIN ENCRYPTED PRIVATE KEY-----"
# The header of an encrypted key in OpenSSL's traditional (pre-PKCS#8) format. Such a key is never Ed25519.
TRADITIONAL_ENCRYPTED_PEM = b"Proc-Type: 4,ENCRYPTED"
MAX_PASSPHRASE_FILE_BYTES = 4096


def _read_passphrase(
    file: str | None, env: str | None, file_flag: str, env_flag: str
) -> bytes | None:
    """The passphrase from a file (not readable by other accounts) or an environment variable, or None.

    Never from the command line, where other local users can see it. Raises PassphraseError with a message that
    names the option and never includes the passphrase.
    """
    if file is not None:
        try:
            raw = _read_private_file(file, MAX_PASSPHRASE_FILE_BYTES + 1)
        except OSError as exc:
            raise PassphraseError(f"cannot read {file_flag} {file!r}: {exc}") from exc
        return passphrase_from_text(raw, f"{file_flag} {file!r}")
    if env is not None:
        value = os.environ.get(env)
        if not value:
            raise PassphraseError(
                f"{env_flag}: the environment variable {env} is not set or is empty"
            )
        return passphrase_from_text(
            value.encode("utf-8", "surrogateescape"), f"{env_flag}: the environment variable {env}"
        )
    return None


def _signing_args(args: argparse.Namespace) -> Signer | int | None:
    """Return a Signer for ``--signing-key``, None for the legacy ephemeral path, or an exit code."""
    passphrase_given = (
        args.signing_key_passphrase_file is not None or args.signing_key_passphrase_env is not None
    )
    if passphrase_given and not args.signing_key:
        sys.stderr.write(
            "--signing-key-passphrase-file and --signing-key-passphrase-env need --signing-key\n"
        )
        return 2
    given = [
        name
        for name in ("signing_key", "key_id", "issuer", "deployment_id")
        if getattr(args, name, None)
    ]
    if not given:
        if args.audience:
            sys.stderr.write("--audience needs --signing-key (it applies to report.v2 only)\n")
            return 2
        return None
    missing = [
        flag
        for flag, name in (
            ("--signing-key", "signing_key"),
            ("--key-id", "key_id"),
            ("--issuer", "issuer"),
            ("--deployment-id", "deployment_id"),
        )
        if not getattr(args, name, None)
    ]
    if missing:
        sys.stderr.write(
            f"signing a report.v2 needs all of --signing-key, --key-id, --issuer and "
            f"--deployment-id; missing {', '.join(missing)}\n"
        )
        return 2
    try:
        pem = _read_private_file(args.signing_key)
    except OSError as exc:
        sys.stderr.write(f"cannot read signing key {args.signing_key!r}: {exc}\n")
        return 2
    try:
        passphrase = _read_passphrase(
            args.signing_key_passphrase_file,
            args.signing_key_passphrase_env,
            "--signing-key-passphrase-file",
            "--signing-key-passphrase-env",
        )
    except PassphraseError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    encrypted = ENCRYPTED_PEM in pem or TRADITIONAL_ENCRYPTED_PEM in pem
    if encrypted and passphrase is None:
        sys.stderr.write(
            f"{args.signing_key!r} is an encrypted key: pass --signing-key-passphrase-file FILE or "
            "--signing-key-passphrase-env NAME\n"
        )
        return 2
    if not encrypted and passphrase is not None:
        sys.stderr.write(
            f"{args.signing_key!r} is not encrypted, but a passphrase was given. Drop the passphrase option, or "
            "create an encrypted key with 'regaudit-fhe keygen --passphrase-file FILE'.\n"
        )
        return 2
    if not encrypted:
        try:
            return Signer.from_pem(
                issuer=args.issuer, key_id=args.key_id, private_pem=pem, password=None
            )
        except (ValueError, TypeError) as exc:
            sys.stderr.write(
                f"cannot load {args.signing_key!r} as an unencrypted Ed25519 private key (PEM): "
                f"{type(exc).__name__}\n"
            )
            return 2
    try:
        private_key = serialization.load_pem_private_key(pem, password=passphrase)
    except (ValueError, TypeError) as exc:
        sys.stderr.write(
            f"cannot open {args.signing_key!r}: wrong passphrase, or the file is damaged: "
            f"{type(exc).__name__}\n"
        )
        return 2
    if not isinstance(private_key, Ed25519PrivateKey):
        sys.stderr.write(
            f"{args.signing_key!r} opened with the passphrase, but it is not an Ed25519 private key; "
            "reports are signed with Ed25519 only\n"
        )
        return 2
    return Signer(
        issuer=args.issuer,
        key_id=args.key_id,
        private_key=private_key,
        public_key=private_key.public_key(),
    )


def _read_private_file(path: str, limit: int | None = None) -> bytes:
    """The bytes of a private file that other local users cannot read (like ssh does).

    The file is opened once and the checks run on what was opened, so a file swapped in between a check and
    the read is never used. A symlink is followed and its target is checked. A regular file or a pipe (as
    from ``<(command)``) is read; a directory, device or socket is refused. The open does not wait for a
    writer, so a named FIFO that nobody writes to reads as empty instead of blocking. At most ``limit``
    bytes are read when one is given.
    """
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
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
        if stat.S_ISFIFO(info.st_mode):
            import fcntl  # POSIX only, like FIFOs

            # Read a pipe in blocking mode so data still being written is waited for. With no writer the
            # read returns end-of-file at once.
            fcntl.fcntl(fd, fcntl.F_SETFL, fcntl.fcntl(fd, fcntl.F_GETFL) & ~os.O_NONBLOCK)
        with os.fdopen(fd, "rb", closefd=False) as handle:
            return handle.read() if limit is None else handle.read(limit)
    finally:
        os.close(fd)


def _write_new_file(path: str, data: bytes, mode: int) -> None:
    """Create ``path`` exclusively with ``mode``; never overwrite an existing file."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(path)
        raise


def _cmd_keygen(args: argparse.Namespace) -> int:
    """Create a long-lived Ed25519 signing key. Exit 0 created | 2 refused (nothing overwritten)."""
    for flag, value in (("--key-id", args.key_id), ("--issuer", args.issuer)):
        if not value or len(value) > 256:
            sys.stderr.write(f"{flag} must be 1..256 characters\n")
            return 2
    if os.path.abspath(args.private_key) == os.path.abspath(args.public_key):
        sys.stderr.write("--private-key and --public-key must be different files\n")
        return 2
    try:
        passphrase = _read_passphrase(
            args.passphrase_file, args.passphrase_env, "--passphrase-file", "--passphrase-env"
        )
    except PassphraseError as exc:
        sys.stderr.write(f"{exc}; nothing created\n")
        return 2
    key = Ed25519PrivateKey.generate()
    if passphrase is None:
        private_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    else:
        private_pem = encrypted_pkcs8_pem(key, passphrase)
    public_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    try:
        _write_new_file(args.private_key, private_pem, 0o600)
    except OSError as exc:
        sys.stderr.write(
            f"cannot create {args.private_key!r}: {exc} (existing files are never overwritten)\n"
        )
        return 2
    try:
        _write_new_file(args.public_key, public_pem, 0o644)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(args.private_key)
        sys.stderr.write(
            f"cannot create {args.public_key!r}: {exc} (existing files are never overwritten)\n"
        )
        return 2
    fingerprint = spki_fingerprint(public_pem.decode("ascii"))
    result: dict[str, Any] = {
        "key_id": args.key_id,
        "issuer": args.issuer,
        "algorithm": "ed25519",
        "fingerprint_sha256": fingerprint,
        "private_key": args.private_key,
        "public_key": args.public_key,
    }
    if passphrase is not None:
        result["encrypted"] = True
    print(json.dumps(result, indent=2))
    if passphrase is None:
        sys.stderr.write(
            "The private key is an UNENCRYPTED file (mode 0600). Keep it out of version control and "
            "backups you do not control; to encrypt a new key with a passphrase use --passphrase-file or "
            "--passphrase-env; for production use a KMS/HSM-backed signer through the library. Give the verifier "
            "the PUBLIC key and this fingerprint over a channel you trust, then have them run: regaudit-fhe trust add\n"
        )
    else:
        sys.stderr.write(
            "The private key is encrypted with your passphrase (PKCS#8, PBKDF2-HMAC-SHA256 at 600,000 iterations, "
            "AES-256-CBC; mode 0600). Anyone with the file and the passphrase can sign as the issuer, so keep the "
            "passphrase somewhere else; for production use a KMS/HSM-backed signer through the library. Give the "
            "verifier the PUBLIC key and this fingerprint over a channel you trust, then have them run: "
            "regaudit-fhe trust add\n"
        )
    return 0


def _load_store_payload(path: str) -> tuple[dict[str, Any], bytes | None]:
    """The ``entries``-form payload of a trust store and its bytes, or an empty one and None if the file is absent."""
    try:
        raw = Path(path).read_bytes()
    except FileNotFoundError:
        return {"entries": {}}, None
    payload = loads_strict(raw, max_bytes=MAX_INPUT_BYTES)
    if not isinstance(payload, dict) or "entries" not in payload:
        raise TrustStoreError(
            f"{path!r} is not an 'entries' trust store; refusing to convert or overwrite it"
        )
    return payload, raw


def _cmd_trust_add(args: argparse.Namespace) -> int:
    """Enrol one key in a trust store. Exit 0 enrolled | 2 refused | 3 store unusable.

    The key is added only when the operator names it and states its expected fingerprint.
    Nothing is ever enrolled from a report.
    """
    try:
        pem = Path(args.public_key).read_text(encoding="ascii")
        actual = spki_fingerprint(pem)
        load_ed25519_public_key(pem)
    except (OSError, ValueError, UnicodeDecodeError) as exc:
        sys.stderr.write(f"cannot use {args.public_key!r} as an Ed25519 public key: {exc}\n")
        return 2
    expected = args.fingerprint.strip().lower()
    if expected != actual:
        sys.stderr.write(
            "fingerprint mismatch: nothing enrolled. The public key file has SHA-256 "
            f"fingerprint {actual}, not {expected}. Compare it against the value the issuer "
            "gave you over a trusted channel.\n"
        )
        return 2
    if not args.key_id or len(args.key_id) > 256 or not args.issuer or len(args.issuer) > 256:
        sys.stderr.write("--key-id and --issuer must be 1..256 characters\n")
        return 2
    named = args.primitive or []
    twice = sorted({p for p in named if named.count(p) > 1})
    if twice:
        sys.stderr.write(f"--primitive {', '.join(twice)} given more than once; nothing enrolled\n")
        return 2
    if args.revocation_pins:
        from ._revocation_cli import refuses_trust_add
        from ._revocation_state import PinStoreError

        try:
            why = refuses_trust_add(args.revocation_pins, actual)
        except PinStoreError as exc:
            sys.stderr.write(f"--revocation-pins: {exc}\n")
            return 3
        if why:
            sys.stderr.write(
                f"refused, nothing enrolled: {why}; a report key must be another key\n"
            )
            return 2
    # The read-modify-write is one step for cooperating processes: lock, read, validate, write, sync.
    # Only taking the lock is reported as "cannot lock"; anything later is reported by the step that failed.
    with contextlib.ExitStack() as stack:
        try:
            locked = stack.enter_context(store_lock(args.store))
        except StoreLockError as exc:
            sys.stderr.write(f"cannot lock {args.store!r}: {exc}\n")
            return 3
        try:
            return _trust_add_locked(args, pem, actual, locked)
        except OSError as exc:
            sys.stderr.write(
                f"trust add failed with an I/O error: {exc}. Run 'regaudit-fhe trust status --store {args.store}' "
                "to see what the store holds before you rely on it.\n"
            )
            return 3


NOT_DURABLE = "NOT confirmed durable"


def _not_durable_message(store: str, key_id: str | None, exc: OSError) -> str:
    what = f"key_id {key_id!r} is in" if key_id else "the new content is in"
    return (
        f"{NOT_DURABLE}: {what} {store!r} and is visible, but syncing it to disk failed ({exc}). "
        "This is not a success and the store may revert after a crash or power loss. Run the same command "
        "again (re-running 'trust add' with the same issuer and key is idempotent and syncs again) or run "
        f"'regaudit-fhe trust status --store {store}' to check what the store holds.\n"
    )


def _trust_add_locked(args: argparse.Namespace, pem: str, actual: str, locked: LockedPath) -> int:
    """``locked`` is the real file. Everything is read and written there; the name as given is only checked."""
    problem = (
        store_file_problem(args.store)
        or store_location_problem(args.store)
        or store_file_problem(locked)
        or store_location_problem(locked)
    )
    if problem is not None:
        sys.stderr.write(
            f"refused, nothing written: another account could have changed {args.store!r}: {problem}. "
            "Fix that and check what the store holds first, because adding a key would make it look reviewed.\n"
        )
        return 3
    problem = store_storage_problem(locked)
    if problem is not None:  # a platform that cannot establish this
        sys.stderr.write(f"warning: strict profiles refuse this store: {problem}\n")
    try:
        payload, base = _load_store_payload(locked)
    except (TrustStoreError, CanonicalError, OSError, RecursionError) as exc:
        sys.stderr.write(f"--store: {exc}\n")
        return 3
    entries = payload["entries"]
    if not isinstance(entries, dict):
        sys.stderr.write("--store: 'entries' must be an object\n")
        return 3
    wanted = {
        "issuer": args.issuer,
        "public_key_pem": pem.strip().replace("\r\n", "\n") + "\n",
        "status": "active",
    }
    if args.primitive:
        wanted["primitives"] = sorted(args.primitive)
    if entries.get(args.key_id) == wanted:
        # Same key_id, issuer and key, still plain active: a repeat (for example after an unconfirmed write). Nothing
        # is replaced; the store is synced again and success is reported only if that now works.
        try:
            sync_store(locked)
        except DurabilityNotConfirmed as exc:
            sys.stderr.write(_not_durable_message(args.store, args.key_id, exc))
            return 3
        return _print_enrolled(args, actual, len(entries), already=True)
    if args.key_id in entries:
        sys.stderr.write(
            f"key_id {args.key_id!r} is already enrolled; rotate by enrolling the new key under a "
            "new key_id (existing entries are never replaced). To change only which primitives an enrolled key is "
            "trusted for, use 'regaudit-fhe trust scope'.\n"
        )
        return 2
    entries[args.key_id] = wanted
    try:
        TrustStore.from_dict(payload)  # the same validation verification will apply
    except TrustStoreError as exc:
        sys.stderr.write(f"refused, nothing written: {exc}\n")
        return 2
    try:
        write_store_atomic(
            locked, (json.dumps(payload, indent=2) + "\n").encode("utf-8"), base=base
        )
    except DurabilityNotConfirmed as exc:
        sys.stderr.write(_not_durable_message(args.store, args.key_id, exc))
        return 3
    except OSError as exc:
        sys.stderr.write(f"cannot write {args.store!r}: {exc}\n")
        return 2
    return _print_enrolled(args, actual, len(entries), already=False)


def _print_enrolled(args: argparse.Namespace, actual: str, count: int, *, already: bool) -> int:
    result: dict[str, Any] = {
        "enrolled": args.key_id,
        "issuer": args.issuer,
        "issuer_binding": "store_entry",
        "authenticated_binding": False,
        "fingerprint_sha256": actual,
        "store": args.store,
        "entries": count,
    }
    if args.primitive:
        result["primitives"] = sorted(args.primitive)
    if already:
        result["already_enrolled"] = True
    print(json.dumps(result, indent=2))
    return 0


def _cmd_trust_list(args: argparse.Namespace) -> int:
    try:
        store = TrustStore.from_json(args.store)
    except TrustStoreError as exc:
        sys.stderr.write(f"--store: {exc}\n")
        return 3
    if store.storage_problem is not None:
        sys.stderr.write(
            f"warning: another account could change this store: {store.storage_problem}\n"
        )
    rows = []
    for key_id, pem in sorted(store.keys.items()):
        entry = store.entry(key_id)
        rows.append(
            {
                "key_id": key_id,
                "issuer": entry.issuer if entry else None,
                "status": entry.status if entry else None,
                "fingerprint_sha256": spki_fingerprint(pem),
                **(
                    {"issuer_source": "operator-declared"}
                    if key_id in store.issuer_declared
                    else {}
                ),
                **(
                    {"primitives": sorted(entry.primitives)}
                    if entry is not None and entry.primitives is not None
                    else {}
                ),
            }
        )
    print(json.dumps(rows, indent=2))
    return 0


def _lifecycle(
    action: Callable[[], dict[str, Any]],
    *,
    edits: bool = False,
    store: str = "the trust store",
    notice: str = LOCAL_NOTICE,
) -> int:
    """Run one lifecycle action. Exit 0 done | 2 refused | 3 store unusable."""
    try:
        print(json.dumps(action(), indent=2))
        if edits:
            sys.stderr.write(notice + "\n")
    except LifecycleRefused as exc:
        sys.stderr.write(f"refused, nothing written: {exc}\n")
        return 2
    except TrustStoreError as exc:
        sys.stderr.write(f"--store: {exc}\n")
        return 3
    except DurabilityNotConfirmed as exc:
        sys.stderr.write(_not_durable_message(store, None, exc))
        return 3
    except StoreLockError as exc:
        sys.stderr.write(f"cannot lock {store!r}: {exc}\n")
        return 3
    except OSError as exc:
        sys.stderr.write(f"cannot write the trust store: {exc}\n")
        return 3
    return 0


def _cmd_trust_status(args: argparse.Namespace) -> int:
    return _lifecycle(lambda: status_rows(args.store, args.key_id))


def _cmd_trust_retire(args: argparse.Namespace) -> int:
    return _lifecycle(
        lambda: retire_key(args.store, args.key_id, at=args.at, now=datetime.now(timezone.utc)),
        edits=True,
        store=args.store,
    )


def _cmd_trust_revoke(args: argparse.Namespace) -> int:
    return _lifecycle(
        lambda: revoke_key(
            args.store,
            args.key_id,
            compromised_from=args.compromised_from,
            now=datetime.now(timezone.utc),
        ),
        edits=True,
        store=args.store,
    )


def _cmd_trust_scope(args: argparse.Namespace) -> int:
    named = args.primitive or []
    twice = sorted({p for p in named if named.count(p) > 1})
    if twice:
        sys.stderr.write(f"--primitive {', '.join(twice)} given more than once; nothing written\n")
        return 2
    return _lifecycle(
        lambda: scope_key(
            args.store,
            args.key_id,
            primitives=None if args.all_audit_primitives else named,
            fingerprint=args.fingerprint,
            now=datetime.now(timezone.utc),
        ),
        edits=True,
        store=args.store,
        notice=SCOPE_NOTICE,
    )


def _cmd_trust_migrate(args: argparse.Namespace) -> int:
    """Write an entries store from a legacy one. Exit 0 written or dry run | 2 refused | 3 source unusable."""
    issuers: dict[str, str] = {}
    for item in args.issuer or []:
        key_id, _, issuer = item.partition("=")
        if not key_id or not issuer or key_id in issuers:
            sys.stderr.write(f"--issuer must be KEY_ID=ISSUER, once per key: {item!r}\n")
            return 2
        issuers[key_id] = issuer
    try:
        done = migrate_store_file(
            args.source,
            args.target,
            issuers,
            now=datetime.now(timezone.utc),
            dry_run=args.dry_run,
        )
        print(json.dumps(done, indent=2))
        if done["source_storage_problem"] is not None:
            sys.stderr.write(
                f"warning: another account could have changed the source: {done['source_storage_problem']}. The new store "
                "does not show that. Compare every fingerprint above with its issuer before you use it.\n"
            )
    except MigrationRefused as exc:
        sys.stderr.write(f"refused, nothing written: {exc}\n")
        return 2
    except (TrustStoreError, OSError) as exc:
        sys.stderr.write(f"{exc}\n")
        return 3
    return 0


def _seconds(value: float | None, flag: str) -> timedelta | None:
    if value is None:
        return None
    if not math.isfinite(value) or value <= 0:
        raise ReplayMigrationRefused(f"{flag} must be positive and finite")
    try:
        return timedelta(seconds=value)
    except OverflowError as exc:
        raise ReplayMigrationRefused(f"{flag} is out of range") from exc


def _cmd_replay_migrate(args: argparse.Namespace) -> int:
    """Exit 0 migrated | 2 refused, the file is as it was | 3 the file could not be used."""
    try:
        history = _seconds(
            args.previous_trust_history_max_age_seconds, "--previous-trust-history-max-age-seconds"
        )
        report = migrate_replay_file(
            args.db,
            now=datetime.now(timezone.utc),
            previous_max_age=_seconds(args.previous_max_age_seconds, "--previous-max-age-seconds"),
            previous_policy_unknown=args.previous_policy_unknown,
            previous_trust_history_max_age=history,
        )
    except ReplayMigrationRefused as exc:
        sys.stderr.write(f"refused, the file is as it was: {exc}\n")
        return 2
    except ReplayStateError as exc:
        sys.stderr.write(f"{exc}\n")
        return 3
    print(json.dumps(report, indent=2))
    return 0


def _cmd_replay_status(args: argparse.Namespace) -> int:
    try:
        print(json.dumps(replay_file_status(args.db), indent=2))
    except ReplayStateError as exc:
        sys.stderr.write(f"{exc}\n")
        return 3
    return 0


def _cmd_schema(args: argparse.Namespace) -> int:
    if args.list:
        for name in list_schemas():
            print(name)
        return 0
    if not args.name:
        sys.stderr.write("regaudit-fhe schema: --list or NAME required\n")
        return 2
    try:
        schema = load_schema(args.name)
    except KeyError as exc:
        sys.stderr.write(f"{exc}\n")
        return 2
    print(json.dumps(schema, indent=2))
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except Exception as exc:
        sys.stderr.write(
            f"regaudit-fhe serve requires the [server] extra: {exc}\n"
            "  pip install regaudit-fhe[server]\n"
        )
        return 2
    import dataclasses

    from .server import (
        apply_switch_interval_from_env,
        assert_safe_bind,
        build_app,
        load_config_from_env,
        uvicorn_options_from_env,
        validate_trust_config,
    )

    try:
        config = load_config_from_env(trust_store_path=args.trust_store)
        if args.allow_self_signed:
            config = dataclasses.replace(config, allow_self_signed=True)
        validate_trust_config(config)
        server_options = uvicorn_options_from_env()
        apply_switch_interval_from_env()
    except (TrustStoreError, RuntimeError) as exc:
        sys.stderr.write(f"refusing to start: {exc}\n")
        return 2
    if config.trust_store is not None and config.trust_store.storage_problem is not None:
        # Only a development policy gets here: the others refuse this store above.
        sys.stderr.write(
            "warning: another account could change which keys this server trusts: "
            f"{config.trust_store.storage_problem}\n"
        )
    try:
        assert_safe_bind(
            args.host, dev_mode=config.dev_mode, allow_self_signed=config.allow_self_signed
        )
    except RuntimeError as exc:
        sys.stderr.write(f"refusing to start: {exc}\n")
        return 2
    try:
        app = build_app(config=config)
    except RuntimeError as exc:  # PolicyError: an invalid numeric or budget setting
        sys.stderr.write(f"refusing to start: {exc}\n")
        return 2
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level="info",
        **server_options,
    )
    return 0


def _positive_seconds(text: str) -> float:
    """argparse type: a positive, finite number of seconds that fits a timedelta."""
    try:
        value = float(text)
        if not math.isfinite(value) or value <= 0:
            raise ValueError
        timedelta(seconds=value)
    except (ValueError, OverflowError):
        raise argparse.ArgumentTypeError(
            f"{text!r} is not a positive, finite number of seconds"
        ) from None
    return value


def _read_policy(path: str, *, strict: bool) -> tuple[bytes, str | None]:
    """The policy, and why another account could change it, if it could. A strict profile refuses that."""
    problem, target = platform_problem(), path
    if problem is None:
        problem, target = resolve_file(path)
    if problem is not None:
        if strict:
            raise OSError(problem)
        return _read_report(path), problem
    fd = os.open(target, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0))
    with os.fdopen(fd, "rb") as handle:
        info = os.fstat(fd)
        problem = file_problem(info, owners=(os.geteuid(), 0)) or acl_problem("the file", fd=fd)
        if problem is not None and strict:
            raise OSError(problem)
        if problem is not None and not stat.S_ISREG(info.st_mode):
            return _read_report(path), problem
        body = handle.read(MAX_INPUT_BYTES + 1)
    if len(body) > MAX_INPUT_BYTES:
        raise OSError(f"it exceeds the {MAX_INPUT_BYTES}-byte limit")
    return body, problem


def _read_report(path: str) -> bytes:
    size = Path(path).stat().st_size
    if size > MAX_INPUT_BYTES:
        raise OSError(f"{size} bytes exceeds the {MAX_INPUT_BYTES}-byte limit")
    return Path(path).read_bytes()


PRIMITIVE_HINT = (
    " The trust store entry for this key does not cover the report's primitive. An entry enrolled without "
    "--primitive covers the six audit primitives and not ai_run: enrol an ai_run issuer's key with "
    "'regaudit-fhe trust add ... --primitive ai_run', or change the scope of a key already enrolled with "
    "'regaudit-fhe trust scope --store STORE --key-id KEY --fingerprint FP --primitive ai_run'."
)


def _refusal_hint(
    trust_status: str, reason: str | None, blocking: tuple[str, ...] | list[str] = ()
) -> str:
    """One stderr line saying what a refusal means (stdout and the exit code are unchanged)."""
    if trust_status == "SELF_SIGNED_ONLY":
        return (
            "not accepted: SELF_SIGNED_ONLY. The report is intact and its signature matches the "
            "key embedded in it, but nothing shows who holds that key. Verify with "
            "--trusted-keys <your trust store> to authenticate the issuer."
        )
    return (
        f"not accepted: {trust_status} ({reason or 'see blocking_reasons'}). "
        "See blocking_reasons in the JSON above and docs/TRUST_SPEC.md."
        + (PRIMITIVE_HINT if "PRIMITIVE_NOT_ALLOWED" in blocking else "")
    )


def _versioned_payload(result: Any, decision: Any, env: Any) -> dict[str, Any]:
    assessment = claim_labels.assess(
        env, trust_status=result.trust_status, accepted=result.accepted
    )
    return response_v2(
        result.to_dict(), None if decision is None else decision.revocation, assessment
    )


def _write_store_notices(trust_store: TrustStore) -> None:
    """Say on stderr when the store's issuer names are not an enrolled binding (only a development policy gets here)."""
    if not trust_store.binds_issuers:
        sys.stderr.write(
            "warning: --trusted-keys states no issuer for its keys, so nothing compared the report's issuer name with "
            "the one enrolled for its key. To use a store under a strict profile, build one with 'regaudit-fhe trust add': "
            "see docs/MIGRATION_0.3.md.\n"
        )
    if trust_store.issuer_declared:
        sys.stderr.write(
            "note: this store's issuers were stated by a local operator with 'trust migrate'. The report's issuer name was "
            "compared with that statement, which is not an authenticated binding. confidential, high-assurance and "
            "secure-v1 refuse this store.\n"
        )


def _write_profile_notice(profile: str) -> None:
    """State the effective profile on stderr (stdout and exit codes are untouched)."""
    if profile == "development":
        sys.stderr.write(
            "note: verification profile in effect: development. A development profile is not a "
            "high-assurance profile: it does not require a maximum report age, replay checking or a "
            "verifier id, and it only warns about a trust store another account could change. "
            "Use --profile to select another profile.\n"
        )
    else:
        sys.stderr.write(
            f"note: verification profile in effect: {profile}. The checks it enforces are listed in "
            "docs/TRUST_SPEC.md; a passing verdict is a result under that profile only.\n"
        )


def _unread_replay_db(db: str, explicit: bool) -> str:
    """The usage error for --replay-db with replay mode off (verify and evaluate)."""
    how = "was set explicitly" if explicit else "is the default"
    return (
        f"--replay-db {db!r} was given but the replay mode is 'off' (it {how}), so replay "
        "protection is disabled and the file would never be read or written. To enable it, pass "
        "--replay-mode check (detect a replay without recording this report) or --replay-mode record "
        "(also record it as seen). To run without replay protection, remove --replay-db.\n"
    )


def _cmd_verify(args: argparse.Namespace) -> int:
    """Exit 0 only if the report is accepted under the selected policy.

    0 accepted | 1 well-formed report refused by policy (including
    SELF_SIGNED_ONLY) | 2 invalid input, command usage or an incompatible
    combination of options | 3 a required trust or verification resource that
    was specified is unavailable or unusable (trust store, replay store). stdout
    carries the JSON verdict for exit 0 and 1 only.
    """
    if args.strict:
        # Never an alias for a profile and never a no-op: the one supported mechanism is --profile.
        sys.stderr.write(
            "--strict is not supported and selects no profile. Use --profile <name> to choose the "
            f"verification profile; valid names: {', '.join(PROFILES)}. "
            "See docs/MIGRATION_0.3.md.\n"
        )
        return 2
    profile_explicit = args.profile is not None
    if args.profile is None:
        args.profile = "development"
    unread = [
        flag
        for flag, value in (
            ("--revocation-pins", args.revocation_pins),
            ("--revocation-state", args.revocation_state),
            ("--revocation-evidence-age-seconds", args.revocation_evidence_age_seconds),
        )
        if value is not None
    ]
    if unread and args.revocation_mode == "off":
        sys.stderr.write(
            f"{', '.join(unread)} was given but --revocation-mode is 'off', so revocation would not be checked. Set "
            "--revocation-mode, or remove the option.\n"
        )
        return 2
    replay_mode_explicit = args.replay_mode is not None
    if args.replay_mode is None:
        args.replay_mode = "off"
    if args.replay_db and args.replay_mode == "off":
        # A replay file that nothing consults is a misconfiguration: the operator believes replays are caught.
        sys.stderr.write(_unread_replay_db(args.replay_db, replay_mode_explicit))
        return 2
    try:
        env = parse_envelope_strict(_read_report(args.input))
    except OSError as exc:
        sys.stderr.write(f"cannot read {args.input!r}: {exc}\n")
        return 2
    except (CanonicalError, EnvelopeFormatError) as exc:
        sys.stderr.write(f"malformed report: {exc}\n")
        return 2

    trust_store: TrustStore | None = None
    if args.trusted_keys is not None:  # supplied (even if empty) => it must be usable
        try:
            trust_store = TrustStore.from_json(
                args.trusted_keys.strip(), private_storage=args.profile != "development"
            )
        except TrustStoreError as exc:
            sys.stderr.write(f"--trusted-keys: {exc}\n")
            return 3
        if trust_store.storage_problem is not None:  # only a development policy gets here
            sys.stderr.write(
                f"warning: another account could change which keys --trusted-keys trusts: {trust_store.storage_problem}\n"
            )
    if trust_store is None and not args.allow_self_signed:
        sys.stderr.write(
            "no trust material: pass --trusted-keys to authenticate the issuer, or "
            "--allow-self-signed for a development-only integrity check "
            "(which can never accept a report).\n"
        )
        return 2

    replay_cache: SqliteReplayCache | None = None
    if args.replay_mode != "off":
        if not args.replay_db:
            sys.stderr.write("--replay-mode requires --replay-db\n")
            return 2
        try:
            replay_cache = SqliteReplayCache(
                args.replay_db, private_storage=args.profile != "development"
            )
        except ReplayStateError as exc:
            sys.stderr.write(f"--replay-db: {exc}\n")
            return 3

    try:
        policy = VerificationPolicy(
            profile=args.profile,
            trust_store=trust_store,
            allow_self_signed=args.allow_self_signed,
            allow_legacy_v1=False if args.refuse_legacy_v1 else None,
            verifier_id=args.verifier_id,
            max_age=timedelta(seconds=args.max_age_seconds) if args.max_age_seconds else None,
            replay_cache=replay_cache,
            replay_mode=args.replay_mode,
            check_provenance=True,
        )
    except PolicyError as exc:
        # An invalid or incompatible combination of options is a command
        # configuration error (2), not a failure of verification infrastructure.
        sys.stderr.write(f"invalid configuration: {exc}\n")
        return 2
    if trust_store is not None:
        _write_store_notices(trust_store)
    if profile_explicit or sys.stderr.isatty():
        _write_profile_notice(args.profile)
    decision = None
    try:
        if args.revocation_mode == "off":
            result = verify(env, policy)
        else:
            # The default path above calls the engine directly and touches no revocation state.
            from ._revocation_cli import build_context
            from ._revocation_gate import verify_with_revocation
            from ._revocation_state import PinStoreError

            try:
                decision = verify_with_revocation(env, policy, build_context(args))
            except PinStoreError as exc:
                sys.stderr.write(f"--revocation-pins: {exc}\n")
                return 3
            result = decision.result
    except PolicyError as exc:
        sys.stderr.write(f"invalid configuration: {exc}\n")
        return 2
    except VerificationUnavailable as exc:
        sys.stderr.write(f"verification not possible: {exc}\n")
        return 3

    versioned = (
        args.response_format == "v2" or args.policy_evidence or args.revocation_mode != "off"
    )
    down: list[str] = []
    if "REPLAY_STATE_UNAVAILABLE" in result.blocking_reasons:
        # The replay store could not be used while verifying. That is an
        # infrastructure failure, not a verdict on the report (exit 3, not 1).
        down.append("the replay store was unavailable")
    if args.revocation_mode != "off":
        from ._revocation_gate import INFRASTRUCTURE_CODES

        down.extend(sorted(INFRASTRUCTURE_CODES.intersection(result.blocking_reasons)))
    if down:
        sys.stderr.write(f"verification not possible: {down[0]}\n")
        if (
            versioned
        ):  # an opted-in client still sees the status; the exit code says no verdict was possible
            print(json.dumps(_versioned_payload(result, decision, env), indent=2))
        return 3
    payload = _versioned_payload(result, decision, env) if versioned else result.to_dict()
    payload["trusted_issuer"] = result.issuer_trusted
    if not result.accepted:
        payload["reason"] = (
            result.blocking_reasons[0] if result.blocking_reasons else result.reasons[0]
        )
    print(json.dumps(payload, indent=2))
    if not result.accepted:
        sys.stderr.write(
            _refusal_hint(result.trust_status, payload.get("reason"), result.blocking_reasons)
            + "\n"
        )
    # Wording only: what the verdict does and does not establish. Written after the verdict, never read by it.
    sys.stderr.write(
        claim_labels.stderr_block(env, trust_status=result.trust_status, accepted=result.accepted)
    )
    return 0 if result.accepted else 1


EVALUATE_MEANING = (
    "A passing decision means: a trusted issuer signed a statement that meets your rules. It does not mean the model "
    "was tested, the metric is true, or any regulation is satisfied.\n"
)
EVALUATE_NOTICE = EVALUATE_MEANING + (
    "note: evaluate verifies under the development profile, without replay checking, and the policy's max_age_days "
    "is the only age limit. Where the evidence is relied on, use --profile, --max-age-seconds and --replay-mode.\n"
)
REFUSED_BEFORE_POLICY_HINT = (
    "not accepted: NOT_TRUSTED. Verification refused the report before the policy was applied. Run "
    "'regaudit-fhe verify' on the same report with the same --trusted-keys to see why.\n"
)
REPLAYED_HINT = (
    "not accepted: NOT_TRUSTED. This report is already recorded in --replay-db (same key id and audit_run_id), so "
    "presenting it again is a replay.\n"
)
REPLAY_NOTE = {
    "check": "The report was checked against --replay-db and not recorded in it.",
    "record": "A report is recorded in --replay-db only when the decision accepts it.",
}


def _evaluate_notice(profile: str, replay_mode: str, max_age_seconds: float | None) -> str:
    if profile == "development" and replay_mode == "off" and max_age_seconds is None:
        return EVALUATE_NOTICE
    age = "" if max_age_seconds is None else f", maximum age {max_age_seconds:g} seconds"
    replay = f" {REPLAY_NOTE[replay_mode]}" if replay_mode in REPLAY_NOTE else ""
    return EVALUATE_MEANING + (
        f"note: evaluate verified under the {profile} profile, replay mode {replay_mode}{age}.{replay} The checks a "
        "profile enforces are listed in docs/TRUST_SPEC.md.\n"
    )


def _cmd_evaluate(args: argparse.Namespace) -> int:
    """Verify an ai_run report, then apply a buyer's policy (``evaluate_evidence``).

    0 accepted | 1 well-formed report rejected (not trusted, wrong primitive or a policy check failed) | 2 invalid
    input or command usage (malformed report or policy, unreadable file, invalid option or combination of options) |
    3 the trust store or replay store given is unusable, or verification is not possible. stdout carries the JSON
    decision for exit 0 and 1 only. With --replay-mode record the report is recorded only when it is accepted.
    """
    from .evidence_policy import PolicyFormatError, evaluate_evidence, parse_policy

    replay_mode_explicit = args.replay_mode is not None
    replay_mode = args.replay_mode or "off"
    if args.replay_db and replay_mode == "off":
        sys.stderr.write(_unread_replay_db(args.replay_db, replay_mode_explicit))
        return 2
    if replay_mode != "off" and not args.replay_db:
        sys.stderr.write("--replay-mode requires --replay-db\n")
        return 2
    strict = args.profile != "development"
    try:
        report = _read_report(args.input)
    except OSError as exc:
        sys.stderr.write(f"cannot read {args.input!r}: {exc}\n")
        return 2
    try:
        parse_envelope_strict(report)  # only to tell a malformed report (2) from a refused one (1)
    except (CanonicalError, EnvelopeFormatError) as exc:
        sys.stderr.write(f"malformed report: {exc}\n")
        return 2
    try:
        policy_bytes, exposed = _read_policy(args.policy, strict=strict)
    except OSError as exc:
        sys.stderr.write(f"cannot read {args.policy!r}: {exc}\n")
        return 2
    try:
        policy = parse_policy(policy_bytes)
    except PolicyFormatError as exc:
        sys.stderr.write(f"--policy: {exc}\n")
        return 2
    if exposed is not None:  # only a development policy gets here
        sys.stderr.write(f"warning: another account could change --policy: {exposed}\n")
    try:
        trust_store = TrustStore.from_json(args.trusted_keys.strip(), private_storage=strict)
    except TrustStoreError as exc:
        sys.stderr.write(f"--trusted-keys: {exc}\n")
        return 3
    if trust_store.storage_problem is not None:  # only a development policy gets here
        sys.stderr.write(
            f"warning: another account could change which keys --trusted-keys trusts: {trust_store.storage_problem}\n"
        )
    replay_cache: SqliteReplayCache | None = None
    if replay_mode != "off":
        try:
            replay_cache = SqliteReplayCache(args.replay_db, private_storage=strict)
        except ReplayStateError as exc:
            sys.stderr.write(f"--replay-db: {exc}\n")
            return 3
    try:
        verification_policy = VerificationPolicy(
            profile=args.profile,
            trust_store=trust_store,
            verifier_id=args.verifier_id,
            max_age=timedelta(seconds=args.max_age_seconds) if args.max_age_seconds else None,
            replay_cache=replay_cache,
            replay_mode=replay_mode,
        )
    except PolicyError as exc:
        sys.stderr.write(f"invalid configuration: {exc}\n")
        return 2
    _write_store_notices(trust_store)
    try:
        decision = evaluate_evidence(
            report,  # bytes: what is verified is what the policy reads
            trust_store,
            policy,
            verification_policy=verification_policy,
        )
    except PolicyError as exc:
        sys.stderr.write(f"invalid configuration: {exc}\n")
        return 2
    except VerificationUnavailable as exc:
        sys.stderr.write(f"verification not possible: {exc}\n")
        return 3
    checked = decision.verification.result if decision.verification is not None else None
    if checked is not None and "REPLAY_STATE_UNAVAILABLE" in checked.blocking_reasons:
        # The replay store failed while verifying: no verdict on the report (3, not 1), as in verify.
        sys.stderr.write("verification not possible: the replay store was unavailable\n")
        return 3
    payload = decision.to_dict()
    payload["report_sha256"] = hashlib.sha256(report).hexdigest()
    payload["policy_sha256"] = hashlib.sha256(policy_bytes).hexdigest()
    print(json.dumps(payload, indent=2))
    if checked is not None and "REPLAY_STATE_UNAVAILABLE" in checked.reasons:
        sys.stderr.write(
            "warning: the replay store could not be used, so this report was not checked against --replay-db or "
            "recorded in it. Under the development profile that is a note, as in verify; any other profile answers 3.\n"
        )
    if "NOT_TRUSTED" in decision.reasons:
        replayed = (
            decision.verification is not None and "REPLAY_DETECTED" in decision.verification.reasons
        )
        sys.stderr.write(REPLAYED_HINT if replayed else REFUSED_BEFORE_POLICY_HINT)
    sys.stderr.write(_evaluate_notice(args.profile, replay_mode, args.max_age_seconds))
    return 0 if decision.accepted else 1


def build_parser() -> argparse.ArgumentParser:
    from ._revocation_cli import add_parsers as add_revocation_parsers
    from ._revocation_cli import add_verify_options as add_revocation_verify_options

    p = argparse.ArgumentParser(
        prog="regaudit-fhe",
        description=(
            "Regulatory audit primitives. The audit and verify commands run plaintext functions and sign the "
            "result. A signed report can authenticate a claim without proving that claim is true."
        ),
    )
    sub = p.add_subparsers(dest="command", required=True)

    audit = sub.add_parser("audit", help="Run an audit primitive.")
    audit.add_argument("primitive", choices=sorted(PRIMITIVES))
    audit.add_argument("--input", "-i", help="JSON input file")
    audit.add_argument("--output", "-o", help="JSON output file (default stdout)")
    audit.add_argument(
        "--schema", action="store_true", help="Print the expected input schema and exit."
    )
    audit.add_argument(
        "--signing-key",
        help="Private Ed25519 key (PEM, from 'regaudit-fhe keygen'). With --key-id, --issuer and "
        "--deployment-id the output is a report.v2 signed by this long-lived key instead of "
        "an ephemeral-key report.v1.",
    )
    audit.add_argument("--key-id", help="key_id the verifier's trust store knows this key by.")
    audit.add_argument("--issuer", help="Issuer name written into the signed report.")
    audit.add_argument("--deployment-id", help="Deployment identifier written into the report.")
    audit.add_argument(
        "--audience",
        action="append",
        help="Verifier identifier the report is meant for (repeatable); a verifier running with "
        "a different --verifier-id refuses it.",
    )
    audit_passphrase = audit.add_mutually_exclusive_group()
    audit_passphrase.add_argument(
        "--signing-key-passphrase-file",
        help="File holding the passphrase of an encrypted --signing-key (the whole file, one final line ending "
        "removed; no access for group or others). Never pass a "
        "passphrase on the command line.",
    )
    audit_passphrase.add_argument(
        "--signing-key-passphrase-env",
        metavar="NAME",
        help="Name of the environment variable holding the passphrase of an encrypted --signing-key.",
    )
    audit.set_defaults(func=_cmd_audit)

    keygen = sub.add_parser(
        "keygen",
        help="Create a long-lived Ed25519 signing key (never overwrites).",
    )
    keygen.add_argument("--key-id", required=True)
    keygen.add_argument("--issuer", required=True)
    keygen.add_argument("--private-key", required=True, help="New file for the private key (0600).")
    keygen.add_argument("--public-key", required=True, help="New file for the public key (PEM).")
    keygen_passphrase = keygen.add_mutually_exclusive_group()
    keygen_passphrase.add_argument(
        "--passphrase-file",
        help="Encrypt the private key with the passphrase in this file (the whole file, one final line ending "
        "removed; no access for group or others): PKCS#8, "
        "PBKDF2-HMAC-SHA256 at 600,000 iterations, AES-256-CBC. Without a passphrase option the key is unencrypted.",
    )
    keygen_passphrase.add_argument(
        "--passphrase-env",
        metavar="NAME",
        help="Encrypt the private key with the passphrase in this environment variable.",
    )
    keygen.set_defaults(func=_cmd_keygen)

    trust = sub.add_parser("trust", help="Manage a verifier's trust store.")
    trust_sub = trust.add_subparsers(dest="trust_command", required=True)
    t_add = trust_sub.add_parser(
        "add",
        help="Enrol one public key. Requires the fingerprint the issuer gave you.",
    )
    t_add.add_argument("--store", required=True, help="Trust store JSON (created if absent).")
    t_add.add_argument("--key-id", required=True)
    t_add.add_argument("--issuer", required=True)
    t_add.add_argument("--public-key", required=True, help="Issuer's public key (PEM file).")
    t_add.add_argument(
        "--fingerprint",
        required=True,
        help="Expected SHA-256 fingerprint of the key, received out of band. Enrolment is "
        "refused if the file does not match.",
    )
    t_add.add_argument(
        "--revocation-pins",
        help="EXPERIMENTAL. Pinned-authority file: refuse a key enrolled there as an authority or anchor.",
    )
    t_add.add_argument(
        "--primitive",
        action="append",
        choices=_PRIMITIVE_NAMES,
        help="Trust this key only for the named primitive (repeatable). Without it the key covers the six audit "
        "primitives and not ai_run, so an ai_run issuer's key needs --primitive ai_run.",
    )
    t_add.set_defaults(func=_cmd_trust_add)
    t_list = trust_sub.add_parser("list", help="List the enrolled keys and their fingerprints.")
    t_list.add_argument("--store", required=True)
    t_list.set_defaults(func=_cmd_trust_list)
    t_status = trust_sub.add_parser(
        "status",
        help="Read-only lifecycle view of a local trust store (unauthenticated file).",
    )
    t_status.add_argument("--store", required=True)
    t_status.add_argument("--key-id", help="Show only this key_id.")
    t_status.set_defaults(func=_cmd_trust_status)
    t_retire = trust_sub.add_parser(
        "retire",
        description="LOCAL VERIFIER POLICY CHANGE: edits only this verifier's trust-store file; not "
        "evidence of issuer-authorised revocation; not distributed; reversible by anyone who can "
        "write the file.",
        help="LOCAL VERIFIER POLICY CHANGE: mark an active key retired in this trust-store file "
        "(planned rotation). One-way; not evidence of issuer-authorised revocation.",
    )
    t_retire.add_argument("--store", required=True)
    t_retire.add_argument("--key-id", required=True)
    t_retire.add_argument(
        "--at", help="RFC 3339 retirement time (default: now; not in the future)."
    )
    t_retire.set_defaults(func=_cmd_trust_retire)
    t_revoke = trust_sub.add_parser(
        "revoke",
        description="LOCAL VERIFIER POLICY CHANGE: edits only this verifier's trust-store file; not "
        "evidence of issuer-authorised revocation; not distributed; reversible by anyone who can "
        "write the file.",
        help="LOCAL VERIFIER POLICY CHANGE: mark a key compromised in this trust-store file. "
        "One-way; not evidence of issuer-authorised revocation. Without --compromised-from the "
        "boundary is unknown and everything the key signed is refused.",
    )
    t_revoke.add_argument("--store", required=True)
    t_revoke.add_argument("--key-id", required=True)
    t_revoke.add_argument("--compromised-from", help="RFC 3339 earliest possible exposure time.")
    t_revoke.set_defaults(func=_cmd_trust_revoke)
    t_scope = trust_sub.add_parser(
        "scope",
        description="LOCAL VERIFIER POLICY CHANGE: edits only this verifier's trust-store file. Sets which "
        "primitives an active enrolled key is trusted for. Not evidence that the issuer agreed to that scope; not "
        "distributed; reversible by anyone who can write the file.",
        help="LOCAL VERIFIER POLICY CHANGE: set which primitives an enrolled active key is trusted for. Requires "
        "the key's fingerprint.",
    )
    t_scope.add_argument("--store", required=True)
    t_scope.add_argument("--key-id", required=True)
    t_scope.add_argument(
        "--fingerprint",
        required=True,
        help="The enrolled key's SHA-256 fingerprint, as for trust add. Nothing is written if it does not match.",
    )
    new_scope = t_scope.add_mutually_exclusive_group(required=True)
    new_scope.add_argument(
        "--primitive",
        action="append",
        choices=_PRIMITIVE_NAMES,
        help="Trust the key only for the named primitive (repeatable). Replaces the entry's current list.",
    )
    new_scope.add_argument(
        "--all-audit-primitives",
        action="store_true",
        help="Remove the list: the key covers the six audit primitives and not ai_run, like an entry enrolled "
        "without --primitive.",
    )
    t_scope.set_defaults(func=_cmd_trust_scope)
    t_migrate = trust_sub.add_parser(
        "migrate",
        help="Write a new entries store from a bare or legacy one, for development and the lenient paths: its issuers "
        "are your statement, and confidential, high-assurance and secure-v1 refuse it. The source is left unchanged; "
        "a legacy revoked key becomes compromised with an unknown boundary.",
    )
    t_migrate.add_argument("--source", required=True)
    t_migrate.add_argument("--target", required=True, help="Must not exist.")
    t_migrate.add_argument(
        "--issuer", action="append", help="KEY_ID=ISSUER for every key; never inferred."
    )
    t_migrate.add_argument("--dry-run", action="store_true")
    t_migrate.set_defaults(func=_cmd_trust_migrate)

    verify_p = sub.add_parser(
        "verify",
        help="Verify an audit envelope (exit 0 only if accepted; see --help epilog).",
        epilog="Exit codes: 0 accepted; 1 refused by policy (including SELF_SIGNED_ONLY); "
        "2 invalid input, usage or incompatible options; 3 a specified trust or verification "
        "resource is unavailable or unusable.",
    )
    verify_p.add_argument("--input", "-i", required=True, help="Audit envelope JSON to verify")
    verify_p.add_argument(
        "--trusted-keys",
        help="Path to a TrustStore JSON (entries form, or the legacy keys/revoked/pins form). "
        "Required to authenticate the issuer.",
    )
    verify_p.add_argument(
        "--strict",
        action="store_true",
        help="Refused with a usage error (exit 2): it selects no profile and never changes a verdict. "
        "Use --profile <name> instead.",
    )
    verify_p.add_argument(
        "--allow-self-signed",
        action="store_true",
        help="DEVELOPMENT ONLY. Check integrity without trust material. The result is "
        "SELF_SIGNED_ONLY and the command exits 1, never 0. With --trusted-keys it has no "
        "effect in the development profile; it is refused (exit 2) in any other profile.",
    )
    verify_p.add_argument(
        "--profile",
        choices=PROFILES,
        default=None,
        help="Verification profile (default: development, which is not a high-assurance profile).",
    )
    verify_p.add_argument("--verifier-id", help="This verifier's audience identifier.")
    verify_p.add_argument(
        "--max-age-seconds",
        type=_positive_seconds,
        help="Refuse reports older than this many seconds.",
    )
    verify_p.add_argument("--replay-db", help="sqlite file for the local persistent replay cache.")
    verify_p.add_argument(
        "--replay-mode",
        choices=("off", "check", "record"),
        default=None,
        help="Local replay detection (default: off). 'record' marks the report as seen in --replay-db "
        "(local only; not a global single-use guarantee). --replay-db with mode off is a "
        "configuration error (exit 2): replay protection would be disabled.",
    )
    verify_p.add_argument(
        "--refuse-legacy-v1", action="store_true", help="Refuse report.v1 envelopes."
    )
    add_revocation_verify_options(verify_p)
    verify_p.set_defaults(func=_cmd_verify)
    evaluate_p = sub.add_parser(
        "evaluate",
        help="Verify an ai_run report against a trust store, then apply your policy file (exit 0 only if accepted).",
        description="Verify an ai_run report against your trust store, then apply your policy file. A passing "
        "decision means a trusted issuer signed a statement that meets your rules, not that the statement is true. "
        "Verification uses the development profile without replay checking unless --profile and --replay-mode say "
        "otherwise. With --replay-mode record a report is recorded only when it is accepted.",
        epilog="Exit codes: 0 accepted; 1 rejected (not trusted, wrong primitive or a policy check failed); "
        "2 invalid input or usage; 3 the trust store or replay store is unusable or verification is not possible.",
    )
    evaluate_p.add_argument("--input", "-i", required=True, help="ai_run report JSON.")
    evaluate_p.add_argument(
        "--trusted-keys",
        required=True,
        help="Trust store JSON. The issuer's entry must name ai_run ('trust add --primitive ai_run').",
    )
    evaluate_p.add_argument(
        "--policy",
        required=True,
        help="Policy JSON (policy_version 1): allowed issuers and key ids, maximum age in days, model digest and "
        "metric rules.",
    )
    evaluate_p.add_argument(
        "--verifier-id",
        help="This verifier's audience identifier. With it, a report whose audience does not include it is "
        "refused. Without it the audience is not checked under the development profile, as in verify.",
    )
    evaluate_p.add_argument(
        "--profile",
        choices=PROFILES,
        default="development",
        help="Verification profile, as in verify (default: development, which is not a high-assurance profile). "
        "confidential and high-assurance need --max-age-seconds and the replay options; high-assurance also needs "
        "--verifier-id.",
    )
    evaluate_p.add_argument(
        "--max-age-seconds",
        type=_positive_seconds,
        help="Refuse reports older than this many seconds, at verification (before the policy's max_age_days).",
    )
    evaluate_p.add_argument(
        "--replay-db", help="sqlite file for the local persistent replay cache."
    )
    evaluate_p.add_argument(
        "--replay-mode",
        choices=("off", "check", "record"),
        default=None,
        help="Local replay detection (default: off). 'check' refuses a report already recorded in --replay-db. "
        "'record' also records the report, only when the decision accepts it, so a report your policy rejects is "
        "not used up. Local only; not a global single-use guarantee. --replay-db with mode off is a usage error.",
    )
    evaluate_p.set_defaults(func=_cmd_evaluate)
    add_revocation_parsers(sub)
    replay = sub.add_parser("replay", help="Inspect or migrate a replay store file.")
    replay_sub = replay.add_subparsers(dest="replay_command", required=True)
    r_status = replay_sub.add_parser("status", help="Read-only description of a replay file.")
    r_status.add_argument("--db", required=True)
    r_status.set_defaults(func=_cmd_replay_status)
    r_migrate = replay_sub.add_parser(
        "migrate",
        help="Build a clean current file from a file written by a published version, and swap it in. Stop every "
        "verifier first. The original is kept as FILE.pre-migration. Anything but the exact published shape is "
        "refused. Its policy was never recorded, so you state it.",
    )
    r_migrate.add_argument("--db", required=True)
    r_migrate.add_argument(
        "--previous-max-age-seconds",
        type=float,
        help="The largest max_age this file ever served: your statement, which becomes the floor.",
    )
    r_migrate.add_argument(
        "--previous-policy-unknown",
        action="store_true",
        help="You do not know. Every report issued up to now is then refused (REPLAY_HISTORY_UNKNOWN).",
    )
    r_migrate.add_argument(
        "--previous-trust-history-max-age-seconds",
        type=float,
        help="The largest trust_history_max_age this file ever served, at most 86400: your statement. Without it, "
        "a trust history as of the migration or earlier is not fresh.",
    )
    r_migrate.set_defaults(func=_cmd_replay_migrate)

    serve = sub.add_parser("serve", help="Run the HTTP audit server (requires [server]).")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", "-p", type=int, default=8080)
    serve.add_argument(
        "--trust-store",
        help="TrustStore JSON used by /v1/verify (overrides REGAUDIT_FHE_TRUST_STORE). "
        "Without one, /v1/verify fails closed.",
    )
    serve.add_argument(
        "--allow-self-signed",
        action="store_true",
        help="DEVELOPMENT ONLY. Let /v1/verify report SELF_SIGNED_ONLY when no trust "
        "store is set. Never yields TRUSTED; refused outside the development "
        "profile and on non-loopback binds.",
    )
    serve.set_defaults(func=_cmd_serve)

    schema = sub.add_parser("schema", help="Dump a bundled JSON Schema by name.")
    schema.add_argument("name", nargs="?", help="Schema name (e.g. fairness.input, envelope).")
    schema.add_argument("--list", action="store_true", help="List all bundled schema names.")
    schema.set_defaults(func=_cmd_schema)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
