"""Input domains of the six audit primitives: the plaintext and the encrypted entry points refuse the same bad input.

The encrypted entry points used to check only for non-finite numbers, so a case the plaintext path refuses (an empty
fairness group, k = 0, a drift histogram with negative mass) was accepted there and produced a meaningless result.
Every case below must raise ``ValueError`` on both. The encrypted calls use a context with no keys: validation runs
before anything needs one.

A second group pins inputs that are accepted and what they return, because the specifications are silent on them.
"""

from __future__ import annotations

import numpy as np
import pytest

pytest.importorskip("tenseal")
import tenseal as ts

import regaudit_fhe as rf
from regaudit_fhe.fhe import primitives as P
from regaudit_fhe.fhe.context import CKKSContext

NAN, INF = float("nan"), float("inf")


@pytest.fixture(scope="module")
def ctx() -> CKKSContext:
    c = ts.context(
        ts.SCHEME_TYPE.CKKS, poly_modulus_degree=16384, coeff_mod_bit_sizes=[60] + [40] * 7 + [60]
    )
    c.global_scale = 2.0**40
    return CKKSContext(
        context=c, scale=2.0**40, poly_modulus_degree=16384, n_slots=8192, rotation_steps=()
    )


def poke(a, i, v):
    b = np.array(a, dtype=float)
    b[i] = v
    return b


HALF = np.array([1, 0, 1, 0, 1, 0, 1, 0.0])
GA = np.array([1, 1, 1, 1, 0, 0, 0, 0.0])
GB = 1 - GA
FAIR = (HALF, HALF, GA, GB)
P4, Q4 = np.full(4, 0.25), np.array([0.4, 0.3, 0.2, 0.1])
COEFFS = [(0, 1, 0.05, 0), (0, 0.95, 0.06, 0), (0, 1.05, 0.04, 0)]
X8 = np.linspace(-0.4, 0.4, 8)
ATTR = np.abs(np.random.default_rng(0).standard_normal(16))
IDS = np.arange(16)
RNG = np.random.default_rng(1)
RISK, TIME, EVENT = (
    RNG.standard_normal(8),
    np.abs(RNG.standard_normal(8)) * 10,
    np.array([1, 1, 0, 1, 1, 0, 1, 1.0]),
)
SCORES, QUANT = np.linspace(0.1, 0.9, 8), np.full(8, 0.5)


def fair(**kw):
    a = {"y_true": HALF, "y_pred": HALF, "group_a": GA, "group_b": GB, "threshold": 0.1}
    a.update(kw)
    return a


def drift(**kw):
    a = {"p": P4, "q": Q4}
    a.update(kw)
    return a


def disagree(**kw):
    a = {"model_polynomials": COEFFS, "test_input": X8, "threshold": 0.05}
    a.update(kw)
    return a


def prov(**kw):
    a = {"attributions": ATTR, "row_ids": IDS, "n_buckets": 4, "k": 2}
    a.update(kw)
    return a


def conc(**kw):
    a = {"risk": RISK, "time": TIME, "event": EVENT}
    a.update(kw)
    return a


def calib(**kw):
    a = {"scores": SCORES, "quantiles": QUANT}
    a.update(kw)
    return a


# name: (plaintext fn, encrypted fn taking (ctx, **kwargs), cases) with the keyword names of the plaintext function
PRIMITIVES = {
    "fairness": (rf.audit_fairness, P.fairness_encrypted, {
        "nan label": fair(y_pred=poke(HALF, 0, NAN)),
        "inf label": fair(y_true=poke(HALF, 0, INF)),
        "empty": fair(y_true=np.array([]), y_pred=np.array([]), group_a=np.array([]), group_b=np.array([])),
        "mismatched": fair(y_pred=HALF[:4]),
        "empty group a": fair(group_a=np.zeros(8)),
        "empty group b": fair(group_b=np.zeros(8)),
        "label 2": fair(y_true=HALF * 2),
        "negative label": fair(y_true=-HALF),
        "threshold nan": fair(threshold=NAN),
        "threshold negative": fair(threshold=-0.1),
        "threshold above one": fair(threshold=1.5),
    }),
    "drift": (rf.audit_drift, P.w1_encrypted, {
        "nan": drift(p=poke(P4, 0, NAN)),
        "inf": drift(q=poke(Q4, 0, INF)),
        "empty": drift(p=np.array([]), q=np.array([])),
        "mismatched": drift(q=Q4[:3]),
        "negative mass in p": drift(p=np.array([-0.5, 0.5, 0.5, 0.5])),
        "negative mass in q": drift(q=np.array([0.5, 0.5, 0.5, -0.5])),
        "p with no mass": drift(p=np.zeros(4)),
        "q with no mass": drift(q=np.zeros(4)),
    }),
    "disagreement": (rf.audit_disagreement, P.disagreement_encrypted, {
        "nan input": disagree(test_input=poke(X8, 0, NAN)),
        "inf input": disagree(test_input=poke(X8, 0, INF)),
        "empty input": disagree(test_input=np.array([])),
        "no models": disagree(model_polynomials=[]),
        "one model": disagree(model_polynomials=COEFFS[:1]),
        "two models": disagree(model_polynomials=COEFFS[:2]),
        "threshold nan": disagree(threshold=NAN),
        "threshold negative": disagree(threshold=-1.0),
        "nan coefficient": disagree(model_polynomials=[(0, NAN, 0.05, 0), *COEFFS[1:]]),
        "inf coefficient": disagree(model_polynomials=[(0, INF, 0.05, 0), *COEFFS[1:]]),
        "wrong coefficient count": disagree(model_polynomials=[(0, 1, 0.05), *COEFFS[1:]]),
    }),
    "provenance": (rf.audit_provenance, P.topk_provenance_encrypted, {
        "nan": prov(attributions=poke(ATTR, 0, NAN)),
        "empty": prov(attributions=np.array([]), row_ids=np.array([])),
        "mismatched ids": prov(row_ids=IDS[:8]),
        "k zero": prov(k=0),
        "k above buckets": prov(k=9),
        "no buckets": prov(n_buckets=0),
    }),
    "concordance": (rf.audit_concordance, P.c_index_encrypted, {
        "nan risk": conc(risk=poke(RISK, 0, NAN)),
        "inf time": conc(time=poke(TIME, 0, INF)),
        "event not binary": conc(event=EVENT * 3),
        "mismatched": conc(time=TIME[:4]),
        "empty": conc(risk=np.array([]), time=np.array([]), event=np.array([])),
    }),
    "calibration": (rf.audit_calibration, P.conformal_encrypted, {
        "nan score": calib(scores=poke(SCORES, 0, NAN)),
        "inf quantile": calib(quantiles=poke(QUANT, 0, INF)),
        "empty": calib(scores=np.array([]), quantiles=np.array([])),
        "mismatched": calib(quantiles=QUANT[:4]),
    }),
}  # fmt: skip

CASES = [(p, c) for p, (_, _, cases) in PRIMITIVES.items() for c in cases]


@pytest.mark.parametrize(("primitive", "case"), CASES, ids=[f"{p}:{c}" for p, c in CASES])
def test_the_plaintext_path_refuses_it(primitive, case):
    plain, _enc, cases = PRIMITIVES[primitive]
    with pytest.raises(ValueError):
        plain(**cases[case])


@pytest.mark.parametrize(("primitive", "case"), CASES, ids=[f"{p}:{c}" for p, c in CASES])
def test_the_encrypted_path_refuses_the_same_input(ctx, primitive, case):
    _plain, enc, cases = PRIMITIVES[primitive]
    with pytest.raises(ValueError):
        enc(ctx, **cases[case])


@pytest.mark.parametrize(("primitive", "case"), CASES, ids=[f"{p}:{c}" for p, c in CASES])
def test_the_input_is_refused_before_anything_is_encrypted(ctx, primitive, case, monkeypatch):
    """TenSEAL 0.3.16 encrypts NaN and infinity without an error, newer versions refuse them, so our own check must."""

    def encrypt(*_args, **_kwargs):
        raise AssertionError("a bad input reached the encryption library")

    monkeypatch.setattr(P.EncryptedSlotVec, "encrypt", encrypt)
    _plain, enc, cases = PRIMITIVES[primitive]
    with pytest.raises(ValueError):
        enc(ctx, **cases[case])


@pytest.mark.parametrize("primitive", sorted(PRIMITIVES))
def test_the_valid_inputs_used_above_are_accepted_by_the_plaintext_path(primitive):
    plain, _enc, _cases = PRIMITIVES[primitive]
    base = {
        "fairness": fair(), "drift": drift(), "disagreement": disagree(),
        "provenance": prov(), "concordance": conc(), "calibration": calib(),
    }[primitive]  # fmt: skip
    plain(**base)  # no exception: the refusals above are about the single changed field


# --- accepted today, unspecified: pinned so a change is visible --------------------------------------------------------


def test_overlapping_groups_are_accepted():
    assert rf.audit_fairness(HALF, HALF, np.ones(8), np.ones(8)).demographic_parity_diff == 0.0


def test_a_c_index_with_no_comparable_pair_is_reported_as_one_half_and_says_so():
    """The convention is c_index = 0.5 when nothing can be compared. comparable_pairs shows that nothing was."""
    r = rf.audit_concordance(RISK, TIME, np.zeros(8))
    assert r.comparable_pairs == 0 and r.c_index == 0.5


def test_a_single_row_has_no_comparable_pair():
    r = rf.audit_concordance(RISK[:1], TIME[:1], EVENT[:1])
    assert r.comparable_pairs == 0 and r.c_index == 0.5


def test_negative_attributions_are_accepted_and_sum_into_buckets():
    r = rf.audit_provenance(-ATTR, IDS, 4, 2)
    assert float(np.sum(r.bucket_aggregates)) == pytest.approx(-float(np.sum(ATTR)))


def test_scores_outside_zero_one_are_accepted_by_calibration():
    assert rf.audit_calibration(SCORES * 100, QUANT).membership.shape == (8,)


def test_a_score_exactly_at_its_quantile_is_not_a_member():
    assert not rf.audit_calibration(QUANT, QUANT).membership.any()


def test_a_histogram_that_is_not_normalised_is_normalised_not_refused():
    a = rf.audit_drift(P4 * 7, Q4 * 3)
    b = rf.audit_drift(P4, Q4)
    assert a.distance == pytest.approx(b.distance)


# --- a rate with a zero denominator -------------------------------------------------------------------------------------


def test_a_group_with_no_true_positives_has_an_undefined_true_positive_rate_and_the_audit_refuses():
    """the rate is undefined, so the audit refuses instead of reporting a disparity made by a floored denominator."""
    from regaudit_fhe.egf_imss import UndefinedFairnessMetric, undefined_rates

    yt = np.array([0, 0, 0, 0, 1, 1, 1, 1.0])
    assert "true_positive_rate:group_a" in undefined_rates(yt, yt, GA, GB)
    with pytest.raises(UndefinedFairnessMetric) as ei:
        rf.audit_fairness(yt, yt, GA, GB)
    assert "true_positive_rate:group_a" in ei.value.rates


def test_a_group_that_predicts_no_positives_has_an_undefined_precision_and_the_audit_refuses():
    from regaudit_fhe.egf_imss import UndefinedFairnessMetric, undefined_rates

    yt = np.array([1, 1, 0, 0, 1, 1, 0, 0.0])
    yp = np.array([0, 0, 0, 0, 1, 1, 0, 0.0])
    assert undefined_rates(yt, yp, GA, GB) == ("precision:group_a",)
    with pytest.raises(UndefinedFairnessMetric):
        rf.audit_fairness(yt, yp, GA, GB)


def test_when_every_rate_is_defined_nothing_is_reported():
    from regaudit_fhe.egf_imss import undefined_rates

    assert undefined_rates(HALF, HALF, GA, GB) == ()


def test_undefined_rates_validates_its_inputs_like_the_audit():
    from regaudit_fhe.egf_imss import undefined_rates

    with pytest.raises(ValueError):
        undefined_rates(HALF * 2, HALF, GA, GB)
    with pytest.raises(ValueError):
        undefined_rates(HALF, HALF[:4], GA, GB)
