"""A passphrase-encrypted signing key: ``keygen --passphrase-file/--passphrase-env`` and the matching ``audit`` options.

Without a passphrase option ``keygen`` writes the same unencrypted PKCS#8 PEM as before. With one it writes an
encrypted PKCS#8 PEM (PBES2: PBKDF2-HMAC-SHA256 at 600,000 iterations, AES-256-CBC), which OpenSSL and
``cryptography`` can read. A passphrase is never taken on the command line, never printed, and a passphrase file must
not be readable by other accounts, like the key itself. Synthetic keys and passphrases only.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from regaudit_fhe._keys import spki_fingerprint
from regaudit_fhe.cli import main

PASSPHRASE = "correct horse battery staple 7"
ENV = "REGAUDIT_TEST_KEY_PASSPHRASE"
FAIRNESS_INPUT = {
    "y_true": [1.0, 0.0, 0.0, 0.0],
    "y_pred": [1.0, 0.0, 1.0, 0.0],
    "group_a": [1.0, 1.0, 0.0, 0.0],
    "group_b": [0.0, 0.0, 1.0, 1.0],
}

PBES2 = bytes.fromhex("06092a864886f70d01050d")
PBKDF2 = bytes.fromhex("06092a864886f70d01050c")
HMAC_SHA256 = bytes.fromhex("06082a864886f70d0209")
AES256_CBC = bytes.fromhex("060960864801650304012a")


def run(capsys, *argv: str) -> tuple[int, str, str]:
    code = main(list(argv))
    out, err = capsys.readouterr()
    return code, out, err


def _secret(path: Path, text: str, mode: int = 0o600) -> str:
    path.write_text(text)
    os.chmod(path, mode)
    return str(path)


def _keygen(capsys, tmp_path: Path, *extra: str, name: str = "lab"):
    return run(
        capsys, "keygen", "--key-id", "lab-1", "--issuer", "eval-lab",
        "--private-key", str(tmp_path / f"{name}.key"), "--public-key", str(tmp_path / f"{name}.pub"), *extra,
    )  # fmt: skip


def _load(path: Path, passphrase: bytes | None):
    return serialization.load_pem_private_key(path.read_bytes(), password=passphrase)


def _der(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """(tag, content, next position) of the DER element at ``pos``. Independent of the code under test."""
    tag = data[pos]
    length = data[pos + 1]
    pos += 2
    if length & 0x80:
        count = length & 0x7F
        length = int.from_bytes(data[pos : pos + count], "big")
        pos += count
    return tag, data[pos : pos + length], pos + length


def _children(content: bytes) -> list[tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(content):
        tag, body, pos = _der(content, pos)
        out.append((tag, body))
    return out


def _pbes2_params(pem: bytes) -> dict:
    import base64

    lines = pem.decode("ascii").strip().splitlines()
    assert lines[0] == "-----BEGIN ENCRYPTED PRIVATE KEY-----"
    assert lines[-1] == "-----END ENCRYPTED PRIVATE KEY-----"
    der = base64.b64decode("".join(lines[1:-1]))
    tag, top, end = _der(der)
    assert tag == 0x30 and end == len(der)
    (alg_tag, alg), (data_tag, encrypted) = _children(top)
    assert alg_tag == 0x30 and data_tag == 0x04
    (oid_tag, oid), (params_tag, params) = _children(alg)
    assert bytes([oid_tag, len(oid)]) + oid == PBES2 and params_tag == 0x30
    (kdf_tag, kdf), (enc_tag, enc) = _children(params)
    assert kdf_tag == 0x30 and enc_tag == 0x30
    (k_oid_tag, k_oid), (k_params_tag, k_params) = _children(kdf)
    assert bytes([k_oid_tag, len(k_oid)]) + k_oid == PBKDF2 and k_params_tag == 0x30
    (salt_tag, salt), (iter_tag, iterations), (prf_tag, prf) = _children(k_params)
    assert salt_tag == 0x04 and iter_tag == 0x02 and prf_tag == 0x30
    (prf_oid_tag, prf_oid), (null_tag, null) = _children(prf)
    assert bytes([prf_oid_tag, len(prf_oid)]) + prf_oid == HMAC_SHA256 and (null_tag, null) == (
        0x05,
        b"",
    )
    (e_oid_tag, e_oid), (iv_tag, iv) = _children(enc)
    assert bytes([e_oid_tag, len(e_oid)]) + e_oid == AES256_CBC and iv_tag == 0x04
    return {
        "salt": salt,
        "iterations": int.from_bytes(iterations, "big"),
        "iv": iv,
        "ciphertext": encrypted,
    }


# ----------------------------------------------------------------------------- keygen


def test_keygen_without_a_passphrase_is_unchanged(capsys, tmp_path):
    code, out, err = _keygen(capsys, tmp_path)
    assert code == 0, err
    text = (tmp_path / "lab.key").read_text()
    assert text.startswith("-----BEGIN PRIVATE KEY-----")
    assert isinstance(_load(tmp_path / "lab.key", None), Ed25519PrivateKey)
    assert "UNENCRYPTED" in err and "--passphrase-file" in err
    assert "encrypted" not in json.loads(out)


def test_keygen_with_a_passphrase_file_writes_an_encrypted_pkcs8_key(capsys, tmp_path):
    secret = _secret(tmp_path / "pass.txt", PASSPHRASE + "\n")
    code, out, err = _keygen(capsys, tmp_path, "--passphrase-file", secret)
    assert code == 0, err
    key_path = tmp_path / "lab.key"
    assert (os.stat(key_path).st_mode & 0o777) == 0o600
    with pytest.raises(TypeError):
        _load(key_path, None)
    with pytest.raises(ValueError):
        _load(key_path, b"wrong passphrase")
    key = _load(key_path, PASSPHRASE.encode())
    public = (tmp_path / "lab.pub").read_text()
    assert spki_fingerprint(
        key.public_key()
        .public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        .decode()
    ) == spki_fingerprint(public)
    result = json.loads(out)
    assert result["encrypted"] is True and result["fingerprint_sha256"] == spki_fingerprint(public)
    assert "UNENCRYPTED" not in err and "encrypted" in err
    assert PASSPHRASE not in out and PASSPHRASE not in err


def test_the_encryption_is_pbes2_pbkdf2_sha256_600000_aes256cbc(capsys, tmp_path):
    secret = _secret(tmp_path / "pass.txt", PASSPHRASE)
    assert _keygen(capsys, tmp_path, "--passphrase-file", secret)[0] == 0
    assert _keygen(capsys, tmp_path, "--passphrase-file", secret, name="other")[0] == 0
    first = _pbes2_params((tmp_path / "lab.key").read_bytes())
    second = _pbes2_params((tmp_path / "other.key").read_bytes())
    assert first["iterations"] == 600_000
    assert len(first["salt"]) == 16 and len(first["iv"]) == 16
    assert len(first["ciphertext"]) % 16 == 0
    assert first["salt"] != second["salt"] and first["iv"] != second["iv"]


def test_keygen_with_a_passphrase_from_the_environment(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASSPHRASE)
    code, _, err = _keygen(capsys, tmp_path, "--passphrase-env", ENV)
    assert code == 0, err
    assert isinstance(_load(tmp_path / "lab.key", PASSPHRASE.encode()), Ed25519PrivateKey)


@pytest.mark.parametrize("ending", ["\n", "\r\n", ""])
def test_one_line_ending_is_not_part_of_the_passphrase(capsys, tmp_path, ending):
    secret = _secret(tmp_path / "pass.txt", PASSPHRASE + ending)
    assert _keygen(capsys, tmp_path, "--passphrase-file", secret)[0] == 0
    assert isinstance(_load(tmp_path / "lab.key", PASSPHRASE.encode()), Ed25519PrivateKey)


def _refused_and_nothing_created(capsys, tmp_path, *extra: str) -> str:
    code, out, err = _keygen(capsys, tmp_path, *extra)
    assert code == 2 and out == ""
    assert not (tmp_path / "lab.key").exists() and not (tmp_path / "lab.pub").exists()
    return err


@pytest.mark.parametrize("text", ["", "\n", "\r\n"])
def test_an_empty_passphrase_is_refused(capsys, tmp_path, text):
    err = _refused_and_nothing_created(
        capsys, tmp_path, "--passphrase-file", _secret(tmp_path / "pass.txt", text)
    )
    assert "empty" in err


def test_a_passphrase_over_1023_bytes_is_refused(capsys, tmp_path):
    err = _refused_and_nothing_created(
        capsys, tmp_path, "--passphrase-file", _secret(tmp_path / "pass.txt", "x" * 1024)
    )
    assert "1023" in err


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
@pytest.mark.parametrize("mode", [0o640, 0o604, 0o644])
def test_a_passphrase_file_other_accounts_can_read_is_refused(capsys, tmp_path, mode):
    err = _refused_and_nothing_created(
        capsys, tmp_path, "--passphrase-file", _secret(tmp_path / "pass.txt", PASSPHRASE, mode)
    )
    assert "too open" in err


def test_a_missing_passphrase_file_is_refused(capsys, tmp_path):
    err = _refused_and_nothing_created(
        capsys, tmp_path, "--passphrase-file", str(tmp_path / "nope.txt")
    )
    assert "--passphrase-file" in err


@pytest.mark.parametrize("value", [None, ""])
def test_a_missing_or_empty_environment_variable_is_refused(capsys, tmp_path, monkeypatch, value):
    if value is None:
        monkeypatch.delenv(ENV, raising=False)
    else:
        monkeypatch.setenv(ENV, value)
    err = _refused_and_nothing_created(capsys, tmp_path, "--passphrase-env", ENV)
    assert ENV in err


def test_a_passphrase_that_is_not_utf8_is_refused(capsys, tmp_path):
    path = tmp_path / "pass.bin"
    path.write_bytes(b"\xff\xfe secret")
    os.chmod(path, 0o600)
    err = _refused_and_nothing_created(capsys, tmp_path, "--passphrase-file", str(path))
    assert "UTF-8" in err


def test_both_passphrase_options_are_a_usage_error(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv(ENV, PASSPHRASE)
    with pytest.raises(SystemExit) as exc:
        _keygen(
            capsys, tmp_path, "--passphrase-file", _secret(tmp_path / "p.txt", PASSPHRASE),
            "--passphrase-env", ENV,
        )  # fmt: skip
    assert exc.value.code == 2
    assert not (tmp_path / "lab.key").exists()


# ----------------------------------------------------------------------------- audit with an encrypted key


@pytest.fixture
def signed(capsys, tmp_path):
    """An encrypted key, its passphrase file, an input file and a trust store enrolling the key."""
    secret = _secret(tmp_path / "pass.txt", PASSPHRASE)
    code, out, err = _keygen(capsys, tmp_path, "--passphrase-file", secret)
    assert code == 0, err
    fingerprint = json.loads(out)["fingerprint_sha256"]
    store = tmp_path / "store.json"
    code, _, err = run(
        capsys, "trust", "add", "--store", str(store), "--key-id", "lab-1", "--issuer", "eval-lab",
        "--public-key", str(tmp_path / "lab.pub"), "--fingerprint", fingerprint,
    )  # fmt: skip
    assert code == 0, err
    data = tmp_path / "input.json"
    data.write_text(json.dumps(FAIRNESS_INPUT))

    class Signed:
        dir = tmp_path
        key = str(tmp_path / "lab.key")
        passphrase_file = secret
        input = str(data)
        trust = str(store)
        report = str(tmp_path / "report.json")

    return Signed()


def _audit(capsys, signed, *extra: str, key: str | None = None):
    return run(
        capsys, "audit", "fairness", "--input", signed.input, "--signing-key", key or signed.key,
        "--key-id", "lab-1", "--issuer", "eval-lab", "--deployment-id", "lab-ci", "--output", signed.report,
        *extra,
    )  # fmt: skip


def test_audit_signs_with_an_encrypted_key_and_the_report_verifies(capsys, signed):
    code, out, err = _audit(capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file)
    assert code == 0, err
    assert PASSPHRASE not in out and PASSPHRASE not in err
    code, out, err = run(capsys, "verify", "-i", signed.report, "--trusted-keys", signed.trust)
    assert code == 0, err
    assert json.loads(out)["trust_status"] == "TRUSTED"


def test_audit_reads_the_passphrase_from_the_environment(capsys, signed, monkeypatch):
    monkeypatch.setenv(ENV, PASSPHRASE)
    code, _, err = _audit(capsys, signed, "--signing-key-passphrase-env", ENV)
    assert code == 0, err


def test_an_encrypted_key_without_a_passphrase_says_what_to_pass(capsys, signed):
    code, out, err = _audit(capsys, signed)
    assert code == 2 and out == ""
    assert "encrypted" in err and "--signing-key-passphrase-file" in err
    assert not Path(signed.report).exists()


def test_a_wrong_passphrase_is_refused(capsys, signed):
    wrong = _secret(signed.dir / "wrong.txt", "not the passphrase")
    code, out, err = _audit(capsys, signed, "--signing-key-passphrase-file", wrong)
    assert code == 2 and out == ""
    assert "wrong passphrase" in err
    assert not Path(signed.report).exists()


def test_a_passphrase_for_an_unencrypted_key_is_refused(capsys, signed, tmp_path):
    assert _keygen(capsys, tmp_path, name="plain")[0] == 0
    code, out, err = _audit(
        capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file,
        key=str(tmp_path / "plain.key"),
    )  # fmt: skip
    assert code == 2 and out == ""
    assert "not encrypted" in err
    assert not Path(signed.report).exists()


def test_an_encrypted_key_made_elsewhere_is_read(capsys, signed, tmp_path):
    """A PKCS#8 key encrypted by another tool (here cryptography's own default, 2048 iterations) still loads."""
    key = Ed25519PrivateKey.generate()
    other = tmp_path / "other.key"
    other.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(PASSPHRASE.encode()),
        )
    )
    os.chmod(other, 0o600)
    code, _, err = _audit(
        capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file, key=str(other)
    )
    assert code == 0, err


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_audit_refuses_a_passphrase_file_other_accounts_can_read(capsys, signed):
    os.chmod(signed.passphrase_file, 0o644)
    code, out, err = _audit(capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file)
    assert code == 2 and out == "" and "too open" in err


def test_audit_passphrase_options_need_a_signing_key(capsys, signed):
    code, out, err = run(
        capsys, "audit", "fairness", "--input", signed.input,
        "--signing-key-passphrase-file", signed.passphrase_file,
    )  # fmt: skip
    assert code == 2 and out == ""
    assert "--signing-key" in err


# ----------------------------------------------------------------------------- what a passphrase or key file may be


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs mkfifo")
def test_a_named_fifo_nobody_writes_to_does_not_block(tmp_path):
    fifo = tmp_path / "pass.fifo"
    os.mkfifo(fifo, 0o600)
    done = subprocess.run(  # noqa: S603 (fixed argv, test-only)
        [sys.executable, "-m", "regaudit_fhe.cli", "keygen", "--key-id", "k", "--issuer", "i",
         "--private-key", str(tmp_path / "k.key"), "--public-key", str(tmp_path / "k.pub"),
         "--passphrase-file", str(fifo)],
        capture_output=True, text=True, timeout=60,
        env={**os.environ, "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src")},
    )  # fmt: skip
    assert done.returncode == 2, done.stderr
    assert "empty" in done.stderr
    assert not (tmp_path / "k.key").exists()


@pytest.mark.skipif(
    not sys.platform.startswith("linux"), reason="a pipe is mode 0600 on Linux, 0660 on macOS"
)
def test_a_passphrase_from_a_pipe_is_read(capsys, tmp_path):
    """``--passphrase-file <(command)`` hands the CLI a pipe; it is read like a file."""
    read_end, write_end = os.pipe()
    try:
        os.write(write_end, (PASSPHRASE + "\n").encode())
        os.close(write_end)
        code, _, err = _keygen(capsys, tmp_path, "--passphrase-file", f"/dev/fd/{read_end}")
    finally:
        os.close(read_end)
    assert code == 0, err
    assert isinstance(_load(tmp_path / "lab.key", PASSPHRASE.encode()), Ed25519PrivateKey)


def test_a_passphrase_file_that_is_a_directory_is_refused(capsys, tmp_path):
    folder = tmp_path / "pass.d"
    folder.mkdir(mode=0o700)
    code, out, err = _keygen(capsys, tmp_path, "--passphrase-file", str(folder))
    assert code == 2 and out == ""
    assert "not a regular file" in err
    assert not (tmp_path / "lab.key").exists()


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits and symlinks")
def test_a_symlinked_passphrase_file_is_read_and_the_target_mode_is_checked(capsys, tmp_path):
    """A secret mounted through a symlink (as Kubernetes does) works; the mode checked is the target's."""
    target = _secret(tmp_path / "real.txt", PASSPHRASE)
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    assert _keygen(capsys, tmp_path, "--passphrase-file", str(link))[0] == 0
    assert isinstance(_load(tmp_path / "lab.key", PASSPHRASE.encode()), Ed25519PrivateKey)
    os.chmod(target, 0o644)
    code, out, err = _keygen(capsys, tmp_path, "--passphrase-file", str(link), name="open")
    assert code == 2 and out == "" and "too open" in err
    assert not (tmp_path / "open.key").exists()


def test_a_passphrase_file_over_4096_bytes_is_refused(capsys, tmp_path):
    secret = _secret(tmp_path / "pass.txt", "p" * 5000)
    code, out, err = _keygen(capsys, tmp_path, "--passphrase-file", secret)
    assert code == 2 and out == ""
    assert "1023" in err
    assert not (tmp_path / "lab.key").exists()


@pytest.mark.parametrize("where", ["file", "env"])
def test_a_passphrase_that_starts_with_a_byte_order_mark_is_refused(
    capsys, tmp_path, monkeypatch, where
):
    if where == "file":
        path = tmp_path / "pass.txt"
        path.write_bytes(b"\xef\xbb\xbf" + PASSPHRASE.encode())
        os.chmod(path, 0o600)
        option = ("--passphrase-file", str(path))
    else:
        monkeypatch.setenv(ENV, "\ufeff" + PASSPHRASE)
        option = ("--passphrase-env", ENV)
    code, out, err = _keygen(capsys, tmp_path, *option)
    assert code == 2 and out == ""
    assert "byte order mark" in err
    assert not (tmp_path / "lab.key").exists()


def test_only_one_final_line_ending_is_removed(capsys, signed, tmp_path):
    two = _secret(tmp_path / "two.txt", "two line endings\n\n")
    one = _secret(tmp_path / "one.txt", "two line endings\n")
    assert _keygen(capsys, tmp_path, "--passphrase-file", two, name="two")[0] == 0
    key = str(tmp_path / "two.key")
    code, out, err = _audit(capsys, signed, "--signing-key-passphrase-file", one, key=key)
    assert code == 2 and out == "" and "wrong passphrase" in err
    code, _, err = _audit(capsys, signed, "--signing-key-passphrase-file", two, key=key)
    assert code == 0, err


def _ec_key(tmp_path: Path, name: str, fmt) -> str:
    from cryptography.hazmat.primitives.asymmetric import ec

    path = tmp_path / name
    path.write_bytes(
        ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM,
            fmt,
            serialization.BestAvailableEncryption(PASSPHRASE.encode()),
        )
    )
    os.chmod(path, 0o600)
    return str(path)


def test_an_encrypted_key_that_is_not_ed25519_is_named_as_such(capsys, signed, tmp_path):
    key = _ec_key(tmp_path, "ec.key", serialization.PrivateFormat.PKCS8)
    code, out, err = _audit(
        capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file, key=key
    )
    assert code == 2 and out == ""
    assert "not an Ed25519" in err and "wrong passphrase" not in err
    assert not Path(signed.report).exists()


def test_a_traditional_encrypted_pem_counts_as_encrypted(capsys, signed, tmp_path):
    key = _ec_key(tmp_path, "legacy.key", serialization.PrivateFormat.TraditionalOpenSSL)
    assert b"Proc-Type: 4,ENCRYPTED" in Path(key).read_bytes()
    code, out, err = _audit(capsys, signed, key=key)
    assert code == 2 and out == ""
    assert "is an encrypted key" in err
    code, out, err = _audit(
        capsys, signed, "--signing-key-passphrase-file", signed.passphrase_file, key=key
    )
    assert code == 2 and "not an Ed25519" in err and "not encrypted" not in err


def test_a_damaged_unencrypted_key_keeps_the_earlier_message(capsys, signed, tmp_path):
    bad = tmp_path / "bad.key"
    bad.write_text("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")
    os.chmod(bad, 0o600)
    code, out, err = _audit(capsys, signed, key=str(bad))
    assert code == 2 and out == ""
    assert "as an unencrypted Ed25519 private key (PEM)" in err


def test_a_signing_key_that_is_not_a_regular_file_is_refused(capsys, signed, tmp_path):
    folder = tmp_path / "key.d"
    folder.mkdir(mode=0o700)
    code, out, err = _audit(capsys, signed, key=str(folder))
    assert code == 2 and out == ""
    assert "not a regular file" in err


# ----------------------------------------------------------------------------- real processes


def test_an_encrypted_key_works_through_real_processes(tmp_path):
    def cli(*args: str, env: dict | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(  # noqa: S603 - fixed argv, no shell
            [sys.executable, "-m", "regaudit_fhe.cli", *args],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=tmp_path,
            check=False,
            env={**os.environ, **(env or {})},
        )

    secret = {ENV: PASSPHRASE}
    made = cli(
        "keygen", "--key-id", "lab-1", "--issuer", "eval-lab", "--private-key", "lab.key",
        "--public-key", "lab.pub", "--passphrase-env", ENV, env=secret,
    )  # fmt: skip
    assert made.returncode == 0, made.stderr
    fingerprint = json.loads(made.stdout)["fingerprint_sha256"]
    (tmp_path / "input.json").write_text(json.dumps(FAIRNESS_INPUT))
    signed = cli(
        "audit", "fairness", "--input", "input.json", "--signing-key", "lab.key", "--key-id", "lab-1",
        "--issuer", "eval-lab", "--deployment-id", "lab-ci", "--output", "report.json",
        "--signing-key-passphrase-env", ENV, env=secret,
    )  # fmt: skip
    assert signed.returncode == 0, signed.stderr
    added = cli(
        "trust", "add", "--store", "store.json", "--key-id", "lab-1", "--issuer", "eval-lab",
        "--public-key", "lab.pub", "--fingerprint", fingerprint,
    )  # fmt: skip
    assert added.returncode == 0, added.stderr
    verified = cli("verify", "-i", "report.json", "--trusted-keys", "store.json")
    assert verified.returncode == 0, verified.stderr
    for result in (made, signed, added, verified):
        assert PASSPHRASE not in result.stdout and PASSPHRASE not in result.stderr
