"""a fairness disparity whose rate has no denominator is undefined, never zero.

The audit used to floor a zero denominator at 1, so a group with no positive labels had a true-positive rate of 0, and the
difference with the other group's real rate was reported as a disparity and could raise the breach flag. It now refuses
(``UndefinedFairnessMetric``, a ``ValueError``) or, on request, reports the affected disparity as ``None``.
"""

from __future__ import annotations

import json
import subprocess
import sys

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe.egf_imss import (
    UndefinedFairnessMetric,
    fairness_circuit_d6,
    fairness_oracle,
    undefined_rates,
)

GA = np.array([1, 1, 1, 1, 0, 0, 0, 0], dtype=float)
GB = 1.0 - GA
# every rate defined: both groups have positives and predict positives
YT = np.array([1, 1, 0, 0, 1, 0, 1, 0], dtype=float)
YP = np.array([1, 0, 1, 1, 1, 0, 0, 0], dtype=float)

PLAIN = (fairness_oracle, fairness_circuit_d6)


def reference(y_true, y_pred, a, b):
    """The mathematical definition, written independently of the library."""
    rate = lambda m: y_pred[m == 1].mean()  # noqa: E731
    tpr = lambda m: y_pred[(m == 1) & (y_true == 1)].sum() / (y_true[m == 1] == 1).sum()  # noqa: E731
    prec = lambda m: y_true[(m == 1) & (y_pred == 1)].sum() / (y_pred[m == 1] == 1).sum()  # noqa: E731
    return rate(a) - rate(b), tpr(a) - tpr(b), prec(a) - prec(b)


# --- defined inputs are unchanged and equal the definition -------------------------------------------------------------


@pytest.mark.parametrize("fn", PLAIN)
def test_when_every_rate_is_defined_the_result_equals_the_definition(fn):
    r = fn(YT, YP, GA, GB)
    dp, eo, pp = reference(YT, YP, GA, GB)
    assert (
        r.demographic_parity_diff,
        r.equal_opportunity_diff,
        r.predictive_parity_diff,
    ) == pytest.approx((dp, eo, pp), abs=1e-9)
    assert r.threshold_breached is bool(max(abs(dp), abs(eo), abs(pp)) > 0.1)
    assert undefined_rates(YT, YP, GA, GB) == ()


# --- refusals ----------------------------------------------------------------------------------------------------------


def _cases():
    z = np.zeros(8)
    return {
        "group A has no positive labels": (
            np.array([0, 0, 0, 0, 1, 1, 0, 1.0]),
            YP,
            ["true_positive_rate:group_a"],
        ),
        "group B has no positive labels": (
            np.array([1, 1, 0, 1, 0, 0, 0, 0.0]),
            YP,
            ["true_positive_rate:group_b"],
        ),
        "no group has positive labels": (
            z,
            YP,
            ["true_positive_rate:group_a", "true_positive_rate:group_b"],
        ),
        "group A predicts nothing": (
            YT,
            np.array([0, 0, 0, 0, 1, 1, 0, 0.0]),
            ["precision:group_a"],
        ),
        "group B predicts nothing": (
            YT,
            np.array([1, 0, 1, 0, 0, 0, 0, 0.0]),
            ["precision:group_b"],
        ),
        "nobody predicts anything": (YT, z, ["precision:group_a", "precision:group_b"]),
    }


@pytest.mark.parametrize("fn", PLAIN)
@pytest.mark.parametrize("name", list(_cases()))
def test_an_undefined_rate_is_refused_with_a_typed_error_naming_only_the_rates(fn, name):
    yt, yp, expected = _cases()[name]
    with pytest.raises(UndefinedFairnessMetric) as ei:
        fn(yt, yp, GA, GB)
    assert isinstance(ei.value, ValueError)
    assert sorted(ei.value.rates) == sorted(expected)
    assert not any(
        ch.isdigit() for ch in str(ei.value).replace("group_a", "").replace("group_b", "")
    ), "the message must carry names, not counts"


@pytest.mark.parametrize("fn", PLAIN)
def test_an_empty_group_is_refused_one_group_empty_or_both(fn):
    for a, b in ((np.zeros(8), np.ones(8)), (np.ones(8), np.zeros(8)), (np.zeros(8), np.zeros(8))):
        with pytest.raises(ValueError, match="zero members"):
            fn(YT, YP, a, b)


@pytest.mark.parametrize("fn", PLAIN)
def test_the_two_plaintext_implementations_agree_on_what_is_undefined(fn):
    rng = np.random.default_rng(11)
    for _ in range(300):
        n = int(rng.integers(2, 12))
        yt = (rng.uniform(size=n) < 0.5).astype(float)
        yp = (rng.uniform(size=n) < 0.5).astype(float)
        ga = (rng.uniform(size=n) < 0.5).astype(float)
        gb = 1.0 - ga
        if ga.sum() == 0 or gb.sum() == 0:
            continue
        expected = undefined_rates(yt, yp, ga, gb)
        try:
            fn(yt, yp, ga, gb)
            refused: tuple[str, ...] = ()
        except UndefinedFairnessMetric as exc:
            refused = tuple(exc.rates)
        assert sorted(refused) == sorted(expected)


# --- the explicit indeterminate outcome --------------------------------------------------------------------------------


@pytest.mark.parametrize("fn", PLAIN)
def test_indeterminate_reports_none_for_the_affected_disparity_and_never_zero(fn):
    yt = np.array([0, 0, 0, 0, 1, 1, 0, 1.0])  # group A has no positives
    r = fn(yt, YP, GA, GB, on_undefined="indeterminate")
    assert r.equal_opportunity_diff is None
    assert r.demographic_parity_diff is not None and r.predictive_parity_diff is not None


@pytest.mark.parametrize("fn", PLAIN)
def test_indeterminate_breach_is_true_only_if_a_defined_disparity_already_exceeds_the_threshold(fn):
    # B predicts nothing: precision undefined; dp is large, so a breach is certain
    yt = YT
    yp = np.array([1, 1, 1, 1, 0, 0, 0, 0.0])
    big = fn(yt, yp, GA, GB, threshold=0.1, on_undefined="indeterminate")
    assert big.predictive_parity_diff is None and big.threshold_breached is True
    # equal prediction rates in both groups, so the defined disparities are small; breach cannot be decided
    yp2 = np.array([0, 1, 0, 0, 1, 0, 0, 0.0])
    yt2 = np.array([1, 0, 0, 0, 0, 0, 0, 0.0])  # B has no positives: TPR_B undefined
    small = fn(yt2, yp2, GA, GB, threshold=0.9, on_undefined="indeterminate")
    assert small.equal_opportunity_diff is None and small.threshold_breached is None


@pytest.mark.parametrize("fn", PLAIN)
def test_an_unknown_on_undefined_value_is_refused(fn):
    with pytest.raises(ValueError, match="on_undefined"):
        fn(YT, YP, GA, GB, on_undefined="zero")


def test_an_indeterminate_report_cannot_be_put_in_a_signed_envelope():
    r = fairness_oracle(np.zeros(8), YP, GA, GB, on_undefined="indeterminate")
    signer = rf.Signer.generate(issuer="t", key_id="k")
    with pytest.raises((ValueError, TypeError, rf.SchemaError)):
        rf.envelope("fairness", r, signer=signer)
    with pytest.raises((ValueError, TypeError, rf.SchemaError)):
        rf.envelope_v2("fairness", r, signer=signer, deployment_id="d")


# --- near-zero and non-binary inputs are not a way round it ------------------------------------------------------------


@pytest.mark.parametrize("fn", PLAIN)
@pytest.mark.parametrize("tiny", [1e-12, 1e-300, 0.5, -0.0001, float("nan")])
def test_a_group_mask_or_label_that_is_not_exactly_zero_or_one_is_refused(fn, tiny):
    bad = GA.copy()
    bad[0] = tiny
    with pytest.raises(ValueError):
        fn(YT, YP, bad, GB)
    bad_label = YT.copy()
    bad_label[0] = tiny
    with pytest.raises(ValueError):
        fn(bad_label, YP, GA, GB)


@pytest.mark.parametrize("fn", PLAIN)
def test_inputs_that_are_not_vectors_are_refused(fn):
    for bad in (np.float64(1.0), YT.reshape(8, 1), YT.reshape(2, 4)):
        with pytest.raises(ValueError, match="one-dimensional"):
            fn(bad, YP, GA, GB)


# --- the command line and the server -----------------------------------------------------------------------------------


def test_the_command_line_refuses_an_undefined_audit_with_exit_2_and_names_the_rate(tmp_path):
    src = tmp_path / "in.json"
    src.write_text(
        json.dumps(
            {
                "y_true": [0, 0, 1, 1],
                "y_pred": [0, 0, 1, 1],
                "group_a": [1, 1, 0, 0],
                "group_b": [0, 0, 1, 1],
            }
        )
    )
    p = subprocess.run(  # noqa: S603 - fixed argv
        [sys.executable, "-I", "-m", "regaudit_fhe.cli", "audit", "fairness", "--input", str(src)],
        capture_output=True, text=True, check=False, cwd=tmp_path,
    )  # fmt: skip
    assert p.returncode == 2, p.stderr
    assert "true_positive_rate:group_a" in p.stderr and "Traceback" not in p.stderr
    assert p.stdout.strip() == ""


def test_the_server_answers_422_and_names_the_rate():
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from regaudit_fhe.server import ServerConfig, build_app
    from tests._asgi import client_for

    app = build_app(
        config=ServerConfig(
            api_keys={},
            dev_mode=True,
            max_body_bytes=1 << 20,
            rate_limit_per_min=600,
            request_timeout_s=30.0,
            cors_origins=[],
        )
    )
    client = client_for(app)
    body = {
        "y_true": [0, 0, 1, 1],
        "y_pred": [0, 0, 1, 1],
        "group_a": [1, 1, 0, 0],
        "group_b": [0, 0, 1, 1],
    }
    r = client.post("/v1/audit/fairness", json=body)
    assert r.status_code == 422, r.text
    assert "undefined" in r.text and "true_positive_rate:group_a" in r.text


# --- the encrypted path ------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("name", list(_cases()))
def test_the_encrypted_path_refuses_before_any_ciphertext_work(monkeypatch, name):
    pytest.importorskip("tenseal")
    from regaudit_fhe.fhe import primitives as P

    def no_backend(_ctx):
        pytest.fail("the refusal must come before the encryption backend is used")

    monkeypatch.setattr(P, "_resolve_backend", no_backend)
    yt, yp, expected = _cases()[name]
    with pytest.raises(UndefinedFairnessMetric) as ei:
        P.fairness_encrypted(object(), yt, yp, GA, GB)
    assert sorted(ei.value.rates) == sorted(expected)


def test_the_encrypted_indeterminate_outcome_needs_keys_so_it_is_checked_on_a_real_context():
    pytest.importorskip("tenseal")
    from regaudit_fhe.fhe import build_d6_context
    from regaudit_fhe.fhe import primitives as P

    ctx = build_d6_context()
    yt = np.array([0, 0, 0, 0, 1, 1, 0, 1.0])
    enc = P.fairness_encrypted(ctx, yt, YP, GA, GB, on_undefined="indeterminate")
    plain = fairness_oracle(yt, YP, GA, GB, on_undefined="indeterminate")
    assert enc.equal_opportunity_diff is None and plain.equal_opportunity_diff is None
    assert enc.demographic_parity_diff == pytest.approx(plain.demographic_parity_diff, abs=1e-4)
    assert enc.threshold_breached == plain.threshold_breached
