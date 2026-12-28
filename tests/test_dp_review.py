"""Differential-privacy review: the mechanisms, the Gaussian calibration, composition, repeated queries, small groups,
the signed disclosure block and invalid budgets.

The Gaussian tests include a control: the classic formula alone does NOT deliver the stated delta for large epsilon,
which is why ``gaussian_sigma`` checks it against the exact privacy parameter.
"""

from __future__ import annotations

import math

import numpy as np
import pytest

from regaudit_fhe import Signer, dp
from regaudit_fhe.report_v2 import envelope_v2, parse_envelope_strict
from regaudit_fhe.reports import canonical_json

# --- the Laplace mechanism ----------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("sensitivity", "epsilon"), [(1.0, 0.1), (1.0, 1.0), (0.01, 0.5), (5.0, 2.0)]
)
def test_the_laplace_privacy_loss_never_exceeds_epsilon_for_neighbouring_values(
    sensitivity, epsilon
):
    """The density ratio of the output for two values that differ by the sensitivity is at most e^epsilon, everywhere."""
    b = dp.laplace_scale(sensitivity=sensitivity, epsilon=epsilon)

    def pdf(x, mu):
        return math.exp(-abs(x - mu) / b) / (2 * b)

    worst = 0.0
    for x in np.linspace(-20 * b, 20 * b + sensitivity, 4001):
        worst = max(worst, abs(math.log(pdf(x, 0.0) / pdf(x, sensitivity))))
    assert worst <= epsilon + 1e-9
    assert worst == pytest.approx(epsilon, rel=1e-9)  # and it is tight: nothing is wasted


def test_the_laplace_draws_follow_the_stated_distribution():
    spec = dp.DPSpec(sensitivity=1.0, epsilon=0.5)
    b = spec.noise_scale()
    rng = dp.make_rng(2026)
    draws = np.sort([dp.privatize_value(0.0, spec, rng) for _ in range(20000)])
    cdf = np.where(draws < 0, 0.5 * np.exp(draws / b), 1 - 0.5 * np.exp(-draws / b))
    ecdf = np.arange(1, len(draws) + 1) / len(draws)
    assert (
        float(np.max(np.abs(ecdf - cdf))) < 0.02
    )  # Kolmogorov-Smirnov distance; 0.01 expected at this sample size


def test_a_wrong_scale_would_be_caught_by_the_same_check():
    b = dp.laplace_scale(sensitivity=1.0, epsilon=0.5) * 2  # twice too noisy
    rng = np.random.default_rng(1)
    draws = np.sort(rng.laplace(0.0, b, 20000))
    cdf = np.where(draws < 0, 0.5 * np.exp(draws / (b / 2)), 1 - 0.5 * np.exp(-draws / (b / 2)))
    ecdf = np.arange(1, len(draws) + 1) / len(draws)
    assert float(np.max(np.abs(ecdf - cdf))) > 0.05


# --- the Gaussian mechanism ---------------------------------------------------------------------------------------------


def test_the_exact_delta_formula_agrees_with_numerical_integration():
    """Independent check of exact_gaussian_delta: integrate max(0, p - e^eps q) for N(0, s^2) and N(1, s^2)."""
    for sigma, eps in [(0.5, 1.0), (1.0, 0.5), (0.3, 3.0), (2.0, 0.1)]:
        xs = np.linspace(-12 * sigma, 1 + 12 * sigma, 400001)
        p = np.exp(-(xs**2) / (2 * sigma**2)) / (sigma * math.sqrt(2 * math.pi))
        q = np.exp(-((xs - 1) ** 2) / (2 * sigma**2)) / (sigma * math.sqrt(2 * math.pi))
        numeric = float(np.trapezoid(np.maximum(0.0, p - math.exp(eps) * q), xs))
        assert dp.exact_gaussian_delta(sensitivity=1.0, epsilon=eps, sigma=sigma) == pytest.approx(
            numeric, rel=2e-3
        )


def test_exact_delta_decreases_as_the_noise_grows():
    vals = [
        dp.exact_gaussian_delta(sensitivity=1.0, epsilon=1.0, sigma=s) for s in (0.5, 1, 2, 4, 8)
    ]
    assert vals == sorted(vals, reverse=True) and vals[-1] < vals[0]


GRID = [(e, d) for e in (0.05, 0.5, 1.0, 1.5, 3, 8, 12, 20, 40) for d in (1e-3, 1e-5, 1e-7, 1e-9)]


@pytest.mark.parametrize(("epsilon", "delta"), GRID)
def test_the_sigma_delivers_the_stated_delta_at_every_epsilon(epsilon, delta):
    sigma = dp.gaussian_sigma(sensitivity=1.0, epsilon=epsilon, delta=delta)
    assert dp.exact_gaussian_delta(sensitivity=1.0, epsilon=epsilon, sigma=sigma) <= delta * (
        1 + 1e-9
    )


def test_control_the_classic_formula_alone_does_not_deliver_the_delta_for_large_epsilon():
    """Why the check exists: at epsilon 20 and delta 1e-9 the classic sigma gives an actual delta about 150 times larger."""
    classic = math.sqrt(2 * math.log(1.25 / 1e-9)) / 20
    actual = dp.exact_gaussian_delta(sensitivity=1.0, epsilon=20, sigma=classic)
    assert actual > 100 * 1e-9
    assert dp.gaussian_sigma(sensitivity=1.0, epsilon=20, delta=1e-9) > classic


@pytest.mark.parametrize(("epsilon", "delta"), [(0.05, 1e-6), (0.5, 1e-5), (1.0, 1e-9)])
def test_up_to_epsilon_one_the_sigma_is_the_classic_value_exactly(epsilon, delta):
    assert (
        dp.gaussian_sigma(sensitivity=2.0, epsilon=epsilon, delta=delta)
        == 2.0 * math.sqrt(2.0 * math.log(1.25 / delta)) / epsilon
    )


@pytest.mark.parametrize(("epsilon", "delta"), GRID)
def test_the_sigma_is_never_below_the_classic_value(epsilon, delta):
    classic = math.sqrt(2 * math.log(1.25 / delta)) / epsilon
    assert dp.gaussian_sigma(sensitivity=1.0, epsilon=epsilon, delta=delta) >= classic * (1 - 1e-12)


def test_the_sigma_scales_with_the_sensitivity():
    a = dp.gaussian_sigma(sensitivity=1.0, epsilon=0.5, delta=1e-6)
    assert dp.gaussian_sigma(sensitivity=3.0, epsilon=0.5, delta=1e-6) == pytest.approx(3 * a)
    big = dp.gaussian_sigma(sensitivity=1.0, epsilon=20, delta=1e-9)
    assert dp.gaussian_sigma(sensitivity=3.0, epsilon=20, delta=1e-9) == pytest.approx(
        3 * big, rel=1e-6
    )


@pytest.mark.parametrize("bad", [0.0, -1.0, math.nan, math.inf, "x"])
def test_the_exact_delta_refuses_a_bad_sigma(bad):
    with pytest.raises((dp.DPError, ValueError)):
        dp.exact_gaussian_delta(sensitivity=1.0, epsilon=1.0, sigma=bad)  # type: ignore[arg-type]


# --- parameter validation -----------------------------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [0.0, -0.5, math.nan, math.inf, -math.inf])
@pytest.mark.parametrize("what", ["epsilon", "sensitivity"])
def test_a_non_positive_or_non_finite_epsilon_or_sensitivity_is_refused(what, bad):
    args = {"sensitivity": 1.0, "epsilon": 1.0}
    args[what] = bad
    with pytest.raises(dp.DPError):
        dp.DPSpec(**args)


@pytest.mark.parametrize("bad", [0.0, 1.0, 1.5, -1e-9, math.nan])
def test_a_gaussian_delta_outside_the_open_unit_interval_is_refused(bad):
    with pytest.raises(dp.DPError):
        dp.DPSpec(sensitivity=1.0, epsilon=1.0, mechanism=dp.GAUSSIAN, delta=bad)


# --- composition and the accountant -------------------------------------------------------------------------------------


def test_basic_composition_adds_epsilons_and_deltas():
    a = dp.PrivacyAccountant()
    a.charge(dp.DPSpec(1.0, 0.3))
    a.charge(dp.DPSpec(1.0, 0.2, dp.GAUSSIAN, 1e-6))
    a.charge(dp.DPSpec(1.0, 0.5, dp.GAUSSIAN, 2e-6))
    assert a.spent_epsilon == pytest.approx(1.0) and a.spent_delta == pytest.approx(3e-6)
    assert a.summary()["composition"] == "basic" and a.summary()["release_count"] == 3


def test_the_budget_stops_a_release_that_would_exceed_it_and_a_refusal_changes_nothing():
    a = dp.PrivacyAccountant(epsilon_budget=1.0)
    for _ in range(10):
        a.charge(dp.DPSpec(1.0, 0.1))
    before = (a.spent_epsilon, a.spent_delta, len(a.releases))
    with pytest.raises(dp.DPError, match="epsilon budget exceeded"):
        a.charge(dp.DPSpec(1.0, 0.1))
    assert (a.spent_epsilon, a.spent_delta, len(a.releases)) == before


def test_the_delta_budget_is_enforced():
    a = dp.PrivacyAccountant(delta_budget=1e-6)
    a.charge(dp.DPSpec(1.0, 1.0, dp.GAUSSIAN, 6e-7))
    with pytest.raises(dp.DPError, match="delta budget exceeded"):
        a.charge(dp.DPSpec(1.0, 1.0, dp.GAUSSIAN, 6e-7))


def test_privatize_report_charges_the_accountant_per_field_and_refuses_past_the_budget():
    spec = dp.DPSpec(1.0, 0.4)
    a = dp.PrivacyAccountant(epsilon_budget=1.0)
    report = {"x": 1.0, "y": 2.0, "z": 3.0}
    dp.privatize_report(report, {"x": spec, "y": spec}, rng=dp.make_rng(1), accountant=a)
    assert a.spent_epsilon == pytest.approx(0.8)
    with pytest.raises(dp.DPError):
        dp.privatize_report(report, {"x": spec}, rng=dp.make_rng(1), accountant=a)


@pytest.mark.parametrize(
    "kwargs",
    [
        {"epsilon_budget": math.nan},
        {"epsilon_budget": math.inf},
        {"epsilon_budget": -1.0},
        {"epsilon_budget": 0.0},
        {"epsilon_budget": True},
        {"epsilon_budget": "1"},
        {"delta_budget": math.nan},
        {"delta_budget": 1.0},
        {"delta_budget": -0.1},
        {"spent_epsilon": -5.0},
        {"spent_epsilon": math.nan},
        {"spent_delta": -1e-9},
    ],
)
def test_an_invalid_budget_or_starting_spend_is_refused_not_treated_as_no_limit(kwargs):
    with pytest.raises(dp.DPError):
        dp.PrivacyAccountant(**kwargs)


def test_none_means_no_limit_and_a_zero_delta_budget_means_no_gaussian_release():
    dp.PrivacyAccountant().charge(dp.DPSpec(1.0, 100.0))
    a = dp.PrivacyAccountant(delta_budget=0.0)
    a.charge(dp.DPSpec(1.0, 1.0))  # Laplace has no delta
    with pytest.raises(dp.DPError):
        a.charge(dp.DPSpec(1.0, 1.0, dp.GAUSSIAN, 1e-9))


def test_the_accountant_is_in_memory_a_new_one_starts_from_zero():
    """Pinned limitation: spend is not persisted. A restart, or a second process, has a fresh budget."""
    first = dp.PrivacyAccountant(epsilon_budget=1.0)
    first.charge(dp.DPSpec(1.0, 1.0))
    assert dp.PrivacyAccountant(epsilon_budget=1.0).spent_epsilon == 0.0


# --- repeated queries ---------------------------------------------------------------------------------------------------


def test_repeating_the_same_release_lets_an_observer_average_the_noise_away():
    """Why composition matters: each release is epsilon-DP, a hundred of them are not."""
    spec = dp.DPSpec(1.0, 0.5)
    rng = dp.make_rng(5)
    truth = 0.37
    one = [dp.privatize_value(truth, spec, rng) for _ in range(300)]
    mean_of_hundred = [
        np.mean([dp.privatize_value(truth, spec, rng) for _ in range(100)]) for _ in range(300)
    ]
    assert np.std(mean_of_hundred) < np.std(one) / 8  # about one tenth: sqrt(100)
    a = dp.PrivacyAccountant()
    for _ in range(100):
        a.charge(spec)
    assert a.spent_epsilon == pytest.approx(50.0)  # what basic composition says those hundred cost


def test_a_budget_refuses_the_release_that_would_make_the_repeats_too_informative():
    a = dp.PrivacyAccountant(epsilon_budget=5.0)
    spec = dp.DPSpec(1.0, 0.5)
    done = 0
    with pytest.raises(dp.DPError):
        for _ in range(100):
            a.charge(spec)
            done += 1
    assert done == 10


# --- small groups -------------------------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("group_size", "noise_exceeds_the_whole_range"),
    [(1, True), (2, True), (10, False), (1000, False)],
)
def test_noise_calibrated_to_a_rate_over_a_small_group_swamps_the_value(
    group_size, noise_exceeds_the_whole_range
):
    """A rate over n people changes by up to 1/n when one person changes, so the Laplace scale at epsilon 0.5 is
    2/n. Over one or two people it is as large as the whole range [0, 1] of the rate: DP does not make a tiny group
    publishable, it makes the answer useless, which is the honest outcome."""
    scale = dp.laplace_scale(sensitivity=1.0 / group_size, epsilon=0.5)
    assert (scale >= 1.0) is noise_exceeds_the_whole_range


def test_the_dp_block_is_covered_by_the_report_signature_in_report_v2():
    import json

    signer = Signer.generate(issuer="acme", key_id="k1")
    report = dp.privatize_report({"x": 1.0}, {"x": dp.DPSpec(1.0, 0.5)}, rng=dp.make_rng(2))[1]
    import numpy as _np

    from regaudit_fhe import audit_drift

    env = envelope_v2(
        "drift",
        audit_drift(_np.array([0.5, 0.5]), _np.array([0.4, 0.6])),
        signer=signer,
        deployment_id="p",
        dp=report,
    )
    d = json.loads(canonical_json(env.to_dict()))
    assert d["dp"] == report
    d["dp"]["fields"]["x"]["epsilon"] = 50.0
    from regaudit_fhe import TrustStore
    from regaudit_fhe.verification import VerificationPolicy, verify

    store = TrustStore.from_dict(
        {
            "entries": {
                "k1": {
                    "issuer": "acme",
                    "public_key_pem": signer.public_key_pem(),
                    "status": "active",
                }
            }
        }
    )
    assert (
        verify(
            parse_envelope_strict(json.dumps(d)),
            VerificationPolicy(profile="development", trust_store=store),
        ).trust_status
        == "INVALID"
    )


# --- what the module does not do ------------------------------------------------------------------------------------------


def test_a_boolean_audit_output_cannot_be_noised_as_if_it_were_a_number():
    with pytest.raises(dp.DPError):
        dp.privatize_report({"breached": True}, {"breached": dp.DPSpec(1.0, 1.0)})


def test_the_default_random_source_is_not_reproducible():
    a = dp.privatize_value(0.0, dp.DPSpec(1.0, 1.0), dp.make_rng())
    b = dp.privatize_value(0.0, dp.DPSpec(1.0, 1.0), dp.make_rng())
    assert a != b


def test_a_seed_makes_the_noise_reproducible_which_is_only_acceptable_for_tests():
    """A fixed seed in production would make the noise predictable and the privacy guarantee void."""
    assert dp.privatize_value(0.0, dp.DPSpec(1.0, 1.0), dp.make_rng(9)) == dp.privatize_value(
        0.0, dp.DPSpec(1.0, 1.0), dp.make_rng(9)
    )
