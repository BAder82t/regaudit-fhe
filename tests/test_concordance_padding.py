"""Padding must never affect the concordance result.

The plaintext circuit pads the vectors to a power of two and rotates cyclically. It used to pair real rows with padded slots
in its sign sums while excluding them from the event count, so for a row count that was not a power of two it disagreed with
the encrypted circuits (0.737 against 0.665 at six rows on one input). Now every sum is masked to real pairs and accumulated
over all shifts before one clamp, which is what the encrypted circuits compute over the ordered pairs of real rows.

Reference: ``all_pairs`` below is written from the definition, independently of the library. The Harrell C-index is the exact
statistic the polynomial sign function approximates; the gap between them is the approximation, not padding.
"""

from __future__ import annotations

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe import esc_cia


def sp(x):
    return 1.5 * x - 0.5 * x**3


def prepare(risk, time_):
    rs, ts = max(float(np.ptp(risk)), 1e-9), max(float(np.ptp(time_)), 1e-9)
    return (risk - risk.mean()) / rs, (time_ - time_.mean()) / ts


def all_pairs(risk, time_, event):
    """The algorithm over every ordered pair of real rows, then one clamp (independent of padding by construction)."""
    n = len(risk)
    rn, tn = prepare(risk, time_)
    s1 = s2 = s3 = e = 0.0
    for i in range(n):
        for j in range(n):
            if i == j:
                continue
            sr, st = sp(rn[i] - rn[j]), sp(tn[j] - tn[i])
            s1 += event[i] * st
            s3 += event[i] * sr
            s2 += event[i] * sr * st
            e += event[i]
    comparable, concordant = max(0.0, (e + s1) / 2), max(0.0, (e + s1 + s2 + s3) / 4)
    return concordant / comparable if comparable > 0 else 0.5


def harrell(risk, time_, event):
    conc = comp = 0.0
    for i in range(len(risk)):
        if event[i] != 1:
            continue
        for j in range(len(risk)):
            if i != j and time_[j] > time_[i]:
                comp += 1
                conc += 1.0 if risk[i] > risk[j] else 0.5 if risk[i] == risk[j] else 0.0
    return conc / comp if comp else 0.5


def inputs(n, seed):
    r = np.random.default_rng(seed)
    return (
        r.standard_normal(n),
        np.abs(r.standard_normal(n)) * 10,
        (r.uniform(size=n) < 0.7).astype(float),
    )


# --- the plaintext circuit equals the definition at every size ----------------------------------------------------------


@pytest.mark.parametrize("n", [2, 3, 4, 5, 6, 7, 8, 9, 11, 12, 13, 16, 17, 20])
def test_the_plaintext_circuit_equals_the_all_pairs_definition_for_any_row_count(n):
    for seed in range(12):
        risk, time_, event = inputs(n, 1000 * n + seed)
        assert rf.c_index_circuit_d6(risk, time_, event).c_index == pytest.approx(
            all_pairs(risk, time_, event), abs=1e-9
        )


def test_the_pair_counts_are_bounded_by_the_number_of_ordered_real_pairs():
    for n in (3, 6, 7, 12):
        risk, time_, event = inputs(n, n)
        r = rf.c_index_circuit_d6(risk, time_, event)
        assert 0 <= r.concordant_pairs <= r.comparable_pairs <= n * (n - 1)


# --- padding is an implementation detail --------------------------------------------------------------------------------


@pytest.mark.parametrize("n", [3, 5, 6, 7, 9, 12])
@pytest.mark.parametrize("extra", [2, 4])
def test_padding_to_a_longer_length_changes_nothing(monkeypatch, n, extra):
    """Pad to a multiple of the usual length: the result must be the same."""
    risk, time_, event = inputs(n, 77 + n)
    usual = rf.c_index_circuit_d6(risk, time_, event)
    real_pad = esc_cia.pad_pow2

    def longer(x):
        p = real_pad(x)
        return np.concatenate([p, np.zeros(len(p) * (extra - 1))])

    monkeypatch.setattr(esc_cia, "pad_pow2", longer)
    padded = rf.c_index_circuit_d6(risk, time_, event)
    assert padded.c_index == pytest.approx(usual.c_index, abs=1e-9)
    assert padded.comparable_pairs == pytest.approx(usual.comparable_pairs, abs=1e-9)
    assert padded.concordant_pairs == pytest.approx(usual.concordant_pairs, abs=1e-9)


def test_permuting_the_rows_does_not_change_the_result():
    risk, time_, event = inputs(7, 5)
    base = rf.c_index_circuit_d6(risk, time_, event).c_index
    perm = np.random.default_rng(0).permutation(7)
    assert rf.c_index_circuit_d6(risk[perm], time_[perm], event[perm]).c_index == pytest.approx(
        base, abs=1e-9
    )


def test_a_single_row_has_no_pairs_and_reports_the_neutral_value():
    r = rf.c_index_circuit_d6(np.array([1.0]), np.array([2.0]), np.array([1.0]))
    assert (r.concordant_pairs, r.comparable_pairs, r.c_index) == (0.0, 0.0, 0.5)


# --- invalid shapes are refused, not reinterpreted ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "risk,time_,event",
    [
        (np.array([]), np.array([]), np.array([])),
        (np.arange(4.0), np.arange(3.0), np.ones(4)),
        (np.arange(4.0), np.arange(4.0), np.ones(5)),
        (np.ones((4, 2)), np.arange(4.0), np.ones(4)),
        (np.arange(4.0).reshape(4, 1), np.arange(4.0), np.ones(4)),
        (np.arange(4.0).reshape(2, 2), np.arange(4.0), np.ones(4)),
        (np.float64(1.0), np.float64(2.0), np.float64(1.0)),
        (np.array([1.0, np.nan, 2.0, 3.0]), np.arange(4.0), np.ones(4)),
        (np.arange(4.0), np.array([1.0, np.inf, 2.0, 3.0]), np.ones(4)),
        (np.arange(4.0), np.arange(4.0), np.array([0.0, 1.0, 2.0, 1.0])),
    ],
)
def test_malformed_input_is_refused_with_a_value_error(risk, time_, event):
    with pytest.raises(ValueError):
        rf.c_index_circuit_d6(risk, time_, event)


# --- the approximation is separate from padding -------------------------------------------------------------------------


def test_the_distance_from_the_exact_harrell_index_is_the_sign_polynomial_not_the_row_count():
    """The circuit is a smooth approximation of Harrell's index: the degree-3 sign polynomial maps a normalised difference of,
    say, 0.2 to 0.29, not to 1. The gap is largest on few rows (about 0.5 at five rows over these inputs) and shrinks as rows
    are added (about 0.13 at sixteen). It is as large at sizes with no padding (4: about 0.45) as with it (5), so padding is
    not its cause. The values are the worst of 20 seeded inputs per size."""
    worst = {}
    for n in (4, 5, 6, 7, 8, 12, 16):
        worst[n] = max(
            abs(
                rf.c_index_circuit_d6(*inputs(n, 9000 + n * 50 + s)).c_index
                - harrell(*inputs(n, 9000 + n * 50 + s))
            )
            for s in range(20)
        )
    assert max(worst.values()) < 0.55, worst
    assert worst[16] < worst[8] < worst[4], worst
    assert worst[4] > 0.3, "an unpadded size already shows the gap, so padding is not the cause"


# --- the encrypted circuits agree ----------------------------------------------------------------------------------------


@pytest.mark.parametrize("n", [5, 6, 7, 12])
def test_tenseal_equals_the_plaintext_circuit_for_sizes_that_are_not_powers_of_two(n):
    pytest.importorskip("tenseal")
    from regaudit_fhe.fhe import build_d6_context
    from regaudit_fhe.fhe import primitives as P

    risk, time_, event = inputs(n, 16 + n)
    enc = P.c_index_encrypted(build_d6_context(), risk, time_, event).c_index
    assert enc == pytest.approx(rf.c_index_circuit_d6(risk, time_, event).c_index, abs=1e-4)
    assert enc == pytest.approx(all_pairs(risk, time_, event), abs=1e-4)
