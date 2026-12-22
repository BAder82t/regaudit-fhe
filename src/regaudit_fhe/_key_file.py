"""A passphrase-encrypted PKCS#8 file for the CLI's Ed25519 signing key.

``cryptography`` writes an encrypted PKCS#8 key with PBKDF2 at a fixed 2048 iterations, which makes a guessed
passphrase cheap to test against a copied file. This module writes the same standard structure (RFC 5958
EncryptedPrivateKeyInfo with PBES2 from RFC 8018: PBKDF2-HMAC-SHA256 and AES-256-CBC) with a chosen iteration count.
Only the ASN.1 wrapper is built here; every cryptographic operation is ``cryptography``'s, and the result is read by
``cryptography.hazmat.primitives.serialization.load_pem_private_key`` and by OpenSSL.

A passphrase protects a copied key file only as well as the passphrase is strong. It does not protect against someone
who can read the passphrase file or the process environment.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import base64
import os

from cryptography.hazmat.primitives import hashes, padding, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

PBKDF2_ITERATIONS = 600_000  # OWASP's 2023 figure for PBKDF2-HMAC-SHA256
MAX_PASSPHRASE_BYTES = 1023  # what OpenSSL and cryptography accept when reading the key back
SALT_BYTES = 16

# DER of the object identifiers (tag, length, value).
_PBES2 = bytes.fromhex("06092a864886f70d01050d")  # 1.2.840.113549.1.5.13
_PBKDF2 = bytes.fromhex("06092a864886f70d01050c")  # 1.2.840.113549.1.5.12
_HMAC_SHA256 = bytes.fromhex("06082a864886f70d0209")  # 1.2.840.113549.2.9
_AES256_CBC = bytes.fromhex("060960864801650304012a")  # 2.16.840.1.101.3.4.1.42
_NULL = b"\x05\x00"


class PassphraseError(ValueError):
    """The passphrase cannot be used; nothing was written."""


def _length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    body = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(body)]) + body


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + _length(len(content)) + content


def _sequence(*parts: bytes) -> bytes:
    return _tlv(0x30, b"".join(parts))


def _octets(value: bytes) -> bytes:
    return _tlv(0x04, value)


def _integer(value: int) -> bytes:
    if value <= 0:
        raise ValueError("only positive integers are encoded here")
    # One extra byte when the top bit is set, so the value stays positive in two's complement.
    return _tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))


def check_passphrase(passphrase: bytes) -> None:
    if not passphrase:
        raise PassphraseError("the passphrase is empty")
    if len(passphrase) > MAX_PASSPHRASE_BYTES:
        raise PassphraseError(f"the passphrase is longer than {MAX_PASSPHRASE_BYTES} bytes")


def encrypted_pkcs8_pem(
    key: Ed25519PrivateKey, passphrase: bytes, *, iterations: int = PBKDF2_ITERATIONS
) -> bytes:
    """``key`` as an ``ENCRYPTED PRIVATE KEY`` PEM: PBES2, PBKDF2-HMAC-SHA256 at ``iterations``, AES-256-CBC."""
    check_passphrase(passphrase)
    if iterations < 1:
        raise ValueError("iterations must be positive")
    salt = os.urandom(SALT_BYTES)
    iv = os.urandom(16)
    derived = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt, iterations=iterations
    ).derive(passphrase)
    plain = key.private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    padder = padding.PKCS7(128).padder()
    padded = padder.update(plain) + padder.finalize()
    encryptor = Cipher(algorithms.AES(derived), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    algorithm = _sequence(
        _PBES2,
        _sequence(
            _sequence(
                _PBKDF2,
                _sequence(_octets(salt), _integer(iterations), _sequence(_HMAC_SHA256, _NULL)),
            ),
            _sequence(_AES256_CBC, _octets(iv)),
        ),
    )
    der = _sequence(algorithm, _octets(ciphertext))
    body = base64.b64encode(der).decode("ascii")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return (
        "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END ENCRYPTED PRIVATE KEY-----\n"
    ).encode("ascii")


def passphrase_from_text(raw: bytes, source: str) -> bytes:
    """The passphrase in a file's bytes or an environment value: UTF-8, one final line ending removed."""
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PassphraseError(f"{source} is not UTF-8 text") from exc
    if raw.startswith(b"\xef\xbb\xbf"):
        # Some editors add a byte order mark. It would silently become part of the passphrase.
        raise PassphraseError(f"{source} starts with a UTF-8 byte order mark; save it without one")
    if raw.endswith(b"\r\n"):
        raw = raw[:-2]
    elif raw.endswith(b"\n"):
        raw = raw[:-1]
    try:
        check_passphrase(raw)
    except PassphraseError as exc:
        raise PassphraseError(f"{source}: {exc}") from exc
    return raw
