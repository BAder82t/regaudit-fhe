"""A report on plain data claims no security level, and reports signed before that change still verify.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

import copy
import dataclasses
import json

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe import cli
from regaudit_fhe.ai_run import ai_run_envelope
from regaudit_fhe.reports import canonical_json, sha256_hex

FORMATS = ("v1", "v2")
CKKS = {"backend": "tenseal-ckks", "poly_modulus_degree": 16384}


@pytest.fixture(scope="module")
def signer():
    return rf.Signer.generate(issuer="acme", key_id="acme-1")


@pytest.fixture(scope="module")
def store(signer):
    return rf.TrustStore.from_dict({"keys": {"acme-1": signer.public_key_pem()}})


def _sign(fmt, signer, **kw):
    report = rf.audit_drift(np.array([0.2, 0.3, 0.5]), np.array([0.25, 0.25, 0.5]))
    if fmt == "v1":
        return rf.envelope("drift", report, signer=signer, **kw)
    return rf.envelope_v2("drift", report, signer=signer, deployment_id="dep-1", **kw)


def _validate(fmt, body):
    (rf.validate_envelope if fmt == "v1" else rf.validate_envelope_v2)(body)


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize(
    "params", [None, rf.ParameterSet(), rf.ParameterSet(library_version="9.9.9")]
)
def test_a_plain_report_signs_zero_and_is_trusted_and_valid(fmt, params, signer, store):
    body = _sign(fmt, signer, parameter_set=params).to_dict()
    assert body["backend"] == "plaintext"
    assert body["parameter_set"]["security_bits"] == 0
    assert body["parameter_set_hash"] == sha256_hex(canonical_json(body["parameter_set"]))
    _validate(fmt, body)
    assert rf.verify_trusted(json.dumps(body), store).trusted


def test_an_ai_run_v1_report_claims_no_security_level(signer):
    env = ai_run_envelope(
        subject={"name": "model", "sha256": "a" * 64},
        inputs=[{"role": "evaluation_dataset", "name": "holdout", "sha256": "b" * 64}],
        claims=[
            {
                "kind": "evaluation_metric",
                "metric": "accuracy",
                "value": 0.93,
                "unit": "fraction",
                "method": "top-1 on the holdout set, one run",
                "dataset": "holdout",
            }
        ],
        signer=signer,
        deployment_id="dep-1",
    )
    assert env.parameter_set["security_bits"] == 0


def test_the_command_line_signs_zero_and_no_label(tmp_path, capsys):
    source = tmp_path / "in.json"
    source.write_text(json.dumps({"p": [0.2, 0.3, 0.5], "q": [0.25, 0.25, 0.5]}))
    assert cli.main(["audit", "drift", "--input", str(source)]) == 0
    body = json.loads(capsys.readouterr().out)
    assert body["parameter_set"]["security_bits"] == 0 and body["regulations"] == []


@pytest.mark.parametrize("fmt", FORMATS)
@pytest.mark.parametrize("bits", [128, 192, 1])
def test_a_plain_report_cannot_be_signed_with_a_security_level(fmt, bits, signer):
    with pytest.raises(ValueError, match="plaintext"):
        _sign(fmt, signer, parameter_set=rf.ParameterSet(security_bits=bits))


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_encrypted_backend_keeps_its_level(fmt, signer):
    for params, bits in (
        (rf.ParameterSet(**CKKS), 128),
        (rf.ParameterSet(**CKKS, security_bits=192), 192),
    ):
        body = _sign(fmt, signer, parameter_set=params).to_dict()
        assert body["parameter_set"]["security_bits"] == bits
        _validate(fmt, body)


@pytest.mark.parametrize("fmt", FORMATS)
def test_an_encrypted_backend_cannot_be_signed_with_the_plaintext_zero(fmt, signer):
    """Copying the default set to another backend carries its 0 along; the schemas refuse that report."""
    copied = dataclasses.replace(rf.ParameterSet(), **CKKS)
    assert copied.security_bits == 0
    with pytest.raises(ValueError, match="tenseal-ckks"):
        _sign(fmt, signer, parameter_set=copied)
    fixed = dataclasses.replace(copied, security_bits=None)
    _validate(fmt, _sign(fmt, signer, parameter_set=fixed).to_dict())


@pytest.mark.parametrize("fmt", FORMATS)
def test_the_schema_allows_zero_for_plaintext_only(fmt, signer):
    plain = _sign(fmt, signer).to_dict()
    encrypted = _sign(fmt, signer, parameter_set=rf.ParameterSet(**CKKS)).to_dict()

    def with_bits(body, bits):
        out = copy.deepcopy(body)
        out["parameter_set"]["security_bits"] = bits
        return out

    for bits in (0, 128, 192):  # 128 and above: reports signed by 0.2.1 and earlier
        _validate(fmt, with_bits(plain, bits))
    for bits in (128, 192):
        _validate(fmt, with_bits(encrypted, bits))
    refused = [with_bits(plain, b) for b in (1, 64, 127, -1, None, "0", False)]
    refused += [with_bits(encrypted, b) for b in (0, 64, 127)]
    for body in refused:
        with pytest.raises(rf.SchemaError):
            _validate(fmt, body)


def test_the_parameter_set_of_an_older_report_can_still_be_rebuilt():
    """A verifier that pins the hash of an older plain report recomputes it by stating the 128 it carries."""
    old = rf.ParameterSet(security_bits=128, library_version="0.2.1")
    assert old.to_dict()["security_bits"] == 128
    assert old.hash() == "9f6e012d6c51ca883991d1c1485883564a9642f92a74bba6bba656753a89b606"
