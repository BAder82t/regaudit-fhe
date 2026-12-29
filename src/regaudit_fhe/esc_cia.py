"""ESC-CIA — survival concordance: Harrell's C-index on plaintext, and a polynomial-sign surrogate for encrypted data.

``harrell_c_index`` is what ``audit_concordance``, the command line and the HTTP server run. It is exact, in plaintext, with
Harrell's rules for ties, and has no encrypted implementation.

``c_index_circuit_d6`` and the encrypted circuits compute a **smoothed surrogate** of Harrell's
concordance index, not the index itself. Over ordered pairs (i, j) of rows, with s(x) = 1.5x - 0.5x^3 applied to
differences of min-max-normalised risk and time,

    A          = sum_ij e_i (1 + s(r_i - r_j)) (1 + s(t_j - t_i)) / 4
    comparable = sum_ij e_i (1 + s(t_j - t_i)) / 2
    value      = A / comparable

With the exact sign function in place of s this is Harrell's index on data without tied times (tested). The cubic
shrinks small differences toward 0, which pulls the value toward 0.5: a perfect ranking of five rows gives about 0.73,
and on random data of 5 to 40 rows the surrogate differed from Harrell's index by 0.05 at the median and 0.29 at most.
Tied times get weight 0.5 whatever the censoring. Every report it produces says so in ``estimator``.

Patent specification: docs/specs/03_esc_cia.md.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from ._slot import SlotVec, pad_pow2, sign_poly_d3
from ._validation import (
    assert_binary,
    assert_finite,
    assert_nonempty,
    assert_same_length,
    assert_vector,
)

# What a CIndexReport's numbers are. The value is part of the signed result, so a report always says which one it holds.
ESTIMATOR_SURROGATE = "harrell-surrogate.sign-poly-d3.v1"
ESTIMATOR_EXACT = "harrell-exact.v1"


@dataclass
class CIndexReport:
    concordant_pairs: float
    comparable_pairs: float
    c_index: float
    # ``harrell-surrogate.sign-poly-d3.v1`` for the circuits (plaintext and encrypted), ``harrell-exact.v1`` for
    # ``harrell_c_index``. A report without this member was made by an older version and holds the surrogate.
    estimator: str = ESTIMATOR_SURROGATE


def harrell_c_index(risk: np.ndarray, time: np.ndarray, event: np.ndarray) -> CIndexReport:
    """Harrell's concordance index, exactly, in plaintext.

    A pair (i, j) is comparable when row i has an event and either ``time[i] < time[j]``, or the times are equal and row
    j is censored (it outlived the event). Two events, or two censored rows, at the same time are not comparable. A
    comparable pair is concordant when ``risk[i] > risk[j]`` and counts one half when the risks are equal. These are the
    rules of Harrell et al. (1996). With no comparable pair the value is the neutral 0.5.
    """
    for _name, _value in (("risk", risk), ("time", time), ("event", event)):
        assert_vector(_name, _value)
    risk = assert_finite("risk", assert_nonempty("risk", risk))
    time = assert_finite("time", assert_nonempty("time", time))
    event = assert_binary("event", event)
    assert_same_length(("risk", risk), ("time", time), ("event", event))
    censored = event != 1
    concordant = 0.0
    comparable = 0.0
    for i in np.flatnonzero(
        ~censored
    ):  # one row at a time, so memory grows with the rows and not with the pairs
        partner = (time > time[i]) | ((time == time[i]) & censored)
        comparable += float(np.count_nonzero(partner))
        concordant += float(np.count_nonzero(partner & (risk < risk[i])))
        concordant += 0.5 * float(np.count_nonzero(partner & (risk == risk[i])))
    ci = concordant / comparable if comparable > 0 else 0.5
    return CIndexReport(concordant, comparable, ci, ESTIMATOR_EXACT)


def c_index_oracle(risk: np.ndarray, time: np.ndarray, event: np.ndarray) -> CIndexReport:
    """The same as :func:`harrell_c_index`, kept under its old name.

    It used to leave out a pair with an event and a censoring at the same time, which Harrell's rules count.
    """
    return harrell_c_index(risk, time, event)


def c_index_circuit_d6(risk: np.ndarray, time: np.ndarray, event: np.ndarray) -> CIndexReport:
    """The polynomial-sign surrogate of Harrell's C-index (see the module docstring), as a depth-budgeted circuit.

    Not Harrell's index: use :func:`harrell_c_index` for that, in plaintext. Returns the surrogate's concordant and
    comparable sums and their ratio, labelled ``estimator="harrell-surrogate.sign-poly-d3.v1"``.

    The ratio is computed in plaintext after decryption: the encrypted
    boundary exposes the aggregated values, not the per-row inputs. The
    calling process still sees those inputs.
    Numerator and denominator each fit in depth 4 below.

    Depth (per-pair shift):
        - sign_poly_d3 on (risk_i - risk_j): 2 levels.
        - sign_poly_d3 on (time_j - time_i): 2 levels.
        - product of the two signs: 3 levels.
        - mul_pt with event indicator (encrypted as ciphertext below for
          generality, treated as ct×ct): 4 levels.
        - cross-slot sum: 4 levels.
      Total: 4 levels.
    """
    for _name, _value in (("risk", risk), ("time", time), ("event", event)):
        assert_vector(_name, _value)
    risk = assert_finite("risk", assert_nonempty("risk", risk))
    time = assert_finite("time", assert_nonempty("time", time))
    event = assert_binary("event", event)
    assert_same_length(("risk", risk), ("time", time), ("event", event))
    n = len(risk)
    risk_arr = np.asarray(risk, dtype=float)
    time_arr = np.asarray(time, dtype=float)
    event_arr = np.asarray(event, dtype=float)

    risk_span = max(float(np.max(risk_arr) - np.min(risk_arr)), 1e-9)
    time_span = max(float(np.max(time_arr) - np.min(time_arr)), 1e-9)
    risk_norm = (risk_arr - float(np.mean(risk_arr))) / risk_span
    time_norm = (time_arr - float(np.mean(time_arr))) / time_span

    risk_p = pad_pow2(risk_norm)
    time_p = pad_pow2(time_norm)
    event_p = pad_pow2(event_arr)
    n_pad = risk_p.shape[0]

    risk_ct = SlotVec.encrypt(risk_p)
    time_ct = SlotVec.encrypt(time_p)
    event_ct = SlotVec.encrypt(event_p)

    # Padding is an implementation detail and must not change the result. A shift pairs slot i with slot (i + shift) mod
    # n_pad; the pair is a real pair only if both slots hold rows. Every sum below is masked to real pairs, so a padded
    # slot is never a partner, and the sums are accumulated over all shifts and clamped once, which is what the
    # encrypted circuits compute over the ordered pairs of real rows.
    s1_total = s2_total = s3_total = e_total = 0.0
    max_depth = 0
    slots = np.arange(n_pad)

    for shift in range(1, n_pad):
        pair_real = ((slots < n) & (((slots + shift) % n_pad) < n)).astype(float)
        if not pair_real.any():
            continue
        risk_rot = risk_ct.rotate(shift)
        time_rot = time_ct.rotate(shift)

        risk_diff = risk_ct - risk_rot
        time_diff = time_rot - time_ct

        sgn_risk = sign_poly_d3(risk_diff)
        sgn_time = sign_poly_d3(time_diff)
        event_pairs = event_ct.mul_pt(
            pair_real
        )  # the event indicator of row i, kept only where the partner is a row

        s1_ct = sgn_time.mul_ct(event_pairs).sum_all()
        s3_ct = sgn_risk.mul_ct(event_pairs).sum_all()
        sgn_prod = sgn_risk.mul_ct(sgn_time)
        s2_ct = sgn_prod.mul_ct(event_pairs).sum_all()

        s1_total += float(s1_ct.first_slot())
        s2_total += float(s2_ct.first_slot())
        s3_total += float(s3_ct.first_slot())
        e_total += float(np.sum(event_p * pair_real))
        max_depth = max(max_depth, s2_ct.depth)

    pairs = float(n * (n - 1))
    comparable_total = max(0.0, min((e_total + s1_total) / 2.0, pairs))
    A_total = max(0.0, min((e_total + s1_total + s2_total + s3_total) / 4.0, pairs))
    ci = A_total / comparable_total if comparable_total > 0 else 0.5

    assert max_depth <= 6, f"depth budget violated: {max_depth}"
    return CIndexReport(A_total, comparable_total, ci)
