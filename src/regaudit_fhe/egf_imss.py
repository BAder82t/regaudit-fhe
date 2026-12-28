"""EGF-IMSS — Encrypted Group-Fairness Disparity Aggregator.

Computes three or more group-fairness disparity metrics over encrypted
predictions and protected-attribute indicators in a single CKKS circuit of
multiplicative depth at most six.

Patent specification: docs/specs/01_egf_imss.md.

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

from dataclasses import dataclass

import numpy as np

from ._slot import SlotVec, pad_pow2, sign_poly_d3
from ._validation import (
    assert_at_least_one_member,
    assert_binary,
    assert_in_range,
    assert_nonempty,
    assert_same_length,
    assert_vector,
)


@dataclass
class FairnessReport:
    """The three disparities and the breach flag.

    With ``on_undefined="indeterminate"`` a disparity whose rate is undefined is ``None``, and ``threshold_breached`` is
    ``True`` if a defined disparity already exceeds the threshold and ``None`` otherwise. Such a report is not a signed
    result: its schema requires numbers, so it cannot be put in an envelope.
    """

    demographic_parity_diff: float | None
    equal_opportunity_diff: float | None
    predictive_parity_diff: float | None
    threshold_breached: bool | None


class UndefinedFairnessMetric(ValueError):
    """A rate behind a fairness disparity has a zero denominator, so the disparity is undefined, not zero.

    ``rates`` names them (for example ``"true_positive_rate:group_a"``). The message carries the names only, never counts.
    It is a ``ValueError``, so the CLI and the HTTP server refuse it the way they refuse any inconsistent input.
    """

    def __init__(self, rates: tuple[str, ...]) -> None:
        self.rates = rates
        super().__init__(
            "the fairness disparity is undefined because a rate has no denominator: "
            + ", ".join(rates)
            + " (a group with no positive labels has no true-positive rate, and a group that predicts no positives has no precision)"
        )


def _undefined_from_masks(
    y_true: np.ndarray, y_pred: np.ndarray, group_a: np.ndarray, group_b: np.ndarray
) -> tuple[str, ...]:
    out: list[str] = []
    for name, mask in (("group_a", group_a), ("group_b", group_b)):
        if float(np.sum(y_true * mask)) == 0:
            out.append(f"true_positive_rate:{name}")
        if float(np.sum(y_pred * mask)) == 0:
            out.append(f"precision:{name}")
    return tuple(out)


def _check_on_undefined(on_undefined: str) -> None:
    if on_undefined not in ("error", "indeterminate"):
        raise ValueError("on_undefined must be 'error' or 'indeterminate'")


def resolve_undefined(
    dp: float, eo: float, pp: float, undefined: tuple[str, ...], threshold: float, on_undefined: str
) -> FairnessReport:
    """Turn the three computed values and the undefined rates into a report, never reporting an undefined value as a number.

    ``eo`` and ``pp`` are the values computed with the old zero-denominator floor; they are discarded when their rates are
    undefined."""
    if not undefined:
        return FairnessReport(dp, eo, pp, max(abs(dp), abs(eo), abs(pp)) > threshold)
    if on_undefined == "error":
        raise UndefinedFairnessMetric(undefined)
    eo_bad = any(r.startswith("true_positive_rate") for r in undefined)
    pp_bad = any(r.startswith("precision") for r in undefined)
    eo_v = None if eo_bad else eo
    pp_v = None if pp_bad else pp
    defined = [abs(v) for v in (dp, eo_v, pp_v) if v is not None]
    return FairnessReport(dp, eo_v, pp_v, True if max(defined) > threshold else None)


def _confusion_oracle(y_true: np.ndarray, y_pred: np.ndarray, mask: np.ndarray):
    tp = float(np.sum(y_pred * y_true * mask))
    fp = float(np.sum(y_pred * (1 - y_true) * mask))
    fn = float(np.sum((1 - y_pred) * y_true * mask))
    tn = float(np.sum((1 - y_pred) * (1 - y_true) * mask))
    return tp, fp, fn, tn


def undefined_rates(
    y_true: np.ndarray, y_pred: np.ndarray, group_a: np.ndarray, group_b: np.ndarray
) -> tuple[str, ...]:
    """Which of the rates behind the three differences are undefined for these inputs.

    A rate is undefined when its denominator is zero: the true-positive rate of a group with no true positives, and the
    precision of a group that predicts no positives. The audit floors such a denominator at 1, so the rate becomes 0 and
    is then compared with the other group's real rate. The difference that results is an artefact of that convention,
    not a measurement, and a breach flag raised by it should be read with that in mind. This function returns the names,
    for example ``"true_positive_rate:group_a"``, and an empty tuple when every rate is defined. It does not change any
    audit result.
    """
    y_true = assert_binary("y_true", y_true)
    y_pred = assert_binary("y_pred", y_pred)
    group_a = assert_binary("group_a", group_a)
    group_b = assert_binary("group_b", group_b)
    assert_same_length(
        ("y_true", y_true), ("y_pred", y_pred), ("group_a", group_a), ("group_b", group_b)
    )
    return _undefined_from_masks(y_true, y_pred, group_a, group_b)


def fairness_oracle(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    group_a: np.ndarray,
    group_b: np.ndarray,
    threshold: float = 0.1,
    on_undefined: str = "error",
) -> FairnessReport:
    """Plaintext reference. Computes three disparity metrics between two groups.

    A group with no members, a group with no positive labels (no true-positive rate) and a group that predicts no
    positives (no precision) make a disparity undefined. An empty group is always refused. The other two raise
    :class:`UndefinedFairnessMetric` unless ``on_undefined="indeterminate"``, which returns ``None`` for the affected
    disparity. A rate is never reported as 0 because its denominator was 0."""
    _check_on_undefined(on_undefined)
    for _name, _value in (
        ("y_true", y_true),
        ("y_pred", y_pred),
        ("group_a", group_a),
        ("group_b", group_b),
    ):
        assert_vector(_name, _value)
    assert_nonempty("y_true", y_true)
    y_true = assert_binary("y_true", y_true)
    y_pred = assert_binary("y_pred", y_pred)
    group_a = assert_binary("group_a", group_a)
    group_b = assert_binary("group_b", group_b)
    assert_same_length(
        ("y_true", y_true), ("y_pred", y_pred), ("group_a", group_a), ("group_b", group_b)
    )
    assert_at_least_one_member("group_a", group_a)
    assert_at_least_one_member("group_b", group_b)
    assert_in_range("threshold", threshold, low=0.0, high=1.0)
    n_a = max(float(np.sum(group_a)), 1.0)
    n_b = max(float(np.sum(group_b)), 1.0)
    tp_a, fp_a, _fn_a, _tn_a = _confusion_oracle(y_true, y_pred, group_a)
    tp_b, fp_b, _fn_b, _tn_b = _confusion_oracle(y_true, y_pred, group_b)
    pos_a = max(float(np.sum(y_true * group_a)), 1.0)
    pos_b = max(float(np.sum(y_true * group_b)), 1.0)
    pred_pos_a = max(tp_a + fp_a, 1.0)
    pred_pos_b = max(tp_b + fp_b, 1.0)
    dp = (tp_a + fp_a) / n_a - (tp_b + fp_b) / n_b
    eo = tp_a / pos_a - tp_b / pos_b
    pp = tp_a / pred_pos_a - tp_b / pred_pos_b
    undefined = _undefined_from_masks(y_true, y_pred, group_a, group_b)
    return resolve_undefined(dp, eo, pp, undefined, threshold, on_undefined)


def fairness_circuit_d6(
    y_true: np.ndarray,
    y_pred: np.ndarray,
    group_a: np.ndarray,
    group_b: np.ndarray,
    threshold: float = 0.1,
    on_undefined: str = "error",
) -> FairnessReport:
    """Depth-budgeted slot-vector circuit producing the same disparity report.

    Undefined rates are handled as in :func:`fairness_oracle` (see :class:`UndefinedFairnessMetric`).

    Group cardinalities ``n_a``, ``n_b`` and label-positive counts ``pos_a``,
    ``pos_b`` are treated as auditor-public per the security model in the
    patent specification, allowing their reciprocals to be encoded as
    plaintext scalars and avoiding an encrypted division.

    Depth:
        - mul_pt of indicator masks against y_pred / y_true: 1 level.
        - cross-slot sum of confusion counts: 0 levels.
        - mul_pt by reciprocal of group size: 1 level.
        - sub between groups: 0 levels.
        - sign_poly_d3 threshold check: 2 levels.
      Total: 4 levels.
    """
    for _name, _value in (
        ("y_true", y_true),
        ("y_pred", y_pred),
        ("group_a", group_a),
        ("group_b", group_b),
    ):
        assert_vector(_name, _value)
    assert_nonempty("y_true", y_true)
    y_true = assert_binary("y_true", y_true)
    y_pred = assert_binary("y_pred", y_pred)
    group_a = assert_binary("group_a", group_a)
    group_b = assert_binary("group_b", group_b)
    assert_same_length(
        ("y_true", y_true), ("y_pred", y_pred), ("group_a", group_a), ("group_b", group_b)
    )
    assert_at_least_one_member("group_a", group_a)
    assert_at_least_one_member("group_b", group_b)
    assert_in_range("threshold", threshold, low=0.0, high=1.0)
    _check_on_undefined(on_undefined)
    undefined = _undefined_from_masks(y_true, y_pred, group_a, group_b)
    if undefined and on_undefined == "error":
        raise UndefinedFairnessMetric(undefined)
    y_t = SlotVec.encrypt(pad_pow2(y_true))
    y_p = SlotVec.encrypt(pad_pow2(y_pred))
    g_a = pad_pow2(group_a)
    g_b = pad_pow2(group_b)
    n = y_t.n

    n_a = max(float(np.sum(g_a)), 1.0)
    n_b = max(float(np.sum(g_b)), 1.0)
    pos_a = max(float(np.sum(pad_pow2(y_true) * g_a)), 1.0)
    pos_b = max(float(np.sum(pad_pow2(y_true) * g_b)), 1.0)

    pred_a = y_p.mul_pt(g_a)
    pred_b = y_p.mul_pt(g_b)
    true_pos_a = y_p.mul_pt(g_a * pad_pow2(y_true))
    true_pos_b = y_p.mul_pt(g_b * pad_pow2(y_true))

    dp_a = pred_a.sum_all().mul_pt(np.full(n, 1.0 / n_a))
    dp_b = pred_b.sum_all().mul_pt(np.full(n, 1.0 / n_b))
    dp = dp_a - dp_b

    eo_a = true_pos_a.sum_all().mul_pt(np.full(n, 1.0 / pos_a))
    eo_b = true_pos_b.sum_all().mul_pt(np.full(n, 1.0 / pos_b))
    eo = eo_a - eo_b

    n_pred_pos_a = max(float(np.sum(pad_pow2(y_pred) * g_a)), 1.0)
    n_pred_pos_b = max(float(np.sum(pad_pow2(y_pred) * g_b)), 1.0)
    pp_a_num = y_p.mul_pt(g_a * pad_pow2(y_true))
    pp_b_num = y_p.mul_pt(g_b * pad_pow2(y_true))
    pp_a = pp_a_num.sum_all().mul_pt(np.full(n, 1.0 / n_pred_pos_a))
    pp_b = pp_b_num.sum_all().mul_pt(np.full(n, 1.0 / n_pred_pos_b))
    pp = pp_a - pp_b

    dp_val = dp.first_slot()
    eo_val = eo.first_slot()
    pp_val = pp.first_slot()

    worst = max(abs(dp_val), abs(eo_val), abs(pp_val))
    breach_input = SlotVec.encrypt(np.full(n, worst - threshold))
    breach_sign = sign_poly_d3(breach_input)
    breached = breach_sign.first_slot() > 0.0

    assert dp.depth <= 6 and eo.depth <= 6 and pp.depth <= 6 and breach_sign.depth <= 6, (
        f"depth budget violated: dp={dp.depth} eo={eo.depth} pp={pp.depth} sign={breach_sign.depth}"
    )

    if undefined:
        return resolve_undefined(dp_val, eo_val, pp_val, undefined, threshold, on_undefined)
    return FairnessReport(dp_val, eo_val, pp_val, breached)
