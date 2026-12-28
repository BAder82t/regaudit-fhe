"""What the concordance audit computes, and that a report says which statistic it holds.

`audit_concordance`, the command line and the HTTP server compute Harrell's index exactly, on plain data. The circuits
(`c_index_circuit_d6`, TenSEAL, OpenFHE) compute a polynomial-sign surrogate of it. These tests show:

* the audit gives the exact index, checked against a reference written here from the definition;
* the circuit's code, given the exact sign function in place of its cubic, computes Harrell's index on data without tied
  times, so the gap between the two comes from the cubic alone;
* every concordance report says which statistic it holds, reports without the label still validate, and the verifier
  notes a report that does not hold the exact index without changing the verdict.
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

import regaudit_fhe as rf
from regaudit_fhe import esc_cia
from regaudit_fhe._slot import SlotVec
from regaudit_fhe.cli import _audit_dispatch
from regaudit_fhe.esc_cia import ESTIMATOR_EXACT, ESTIMATOR_SURROGATE

VEC = Path(__file__).parent / "vectors" / "published_0_1_0"


def harrell_from_the_definition(risk, time, event) -> float:
    """Harrell et al. (1996), written independently of the library. Comparable: the earlier time is an event; at equal
    times, an event against a censored row. Concordant: the event row has the higher risk; equal risks count half."""
    num = den = 0.0
    for i in range(len(risk)):
        for j in range(len(risk)):
            if i == j or event[i] != 1:
                continue
            if time[i] < time[j] or (time[i] == time[j] and event[j] == 0):
                den += 1
                num += 1.0 if risk[i] > risk[j] else 0.5 if risk[i] == risk[j] else 0.0
    return num / den if den else 0.5


def _data(seed: int, *, ties: bool):
    rng = np.random.default_rng(seed)
    n = int(rng.integers(5, 31))
    risk = rng.normal(size=n)
    time = rng.exponential(100, size=n) + 1
    if ties:
        risk = np.round(risk, 1)
        time = np.round(time / 25) * 25 + 1
    event = (rng.random(n) < 0.7).astype(float)
    event[0] = 1.0
    return risk, time, event


# --- the exact index --------------------------------------------------------------------------------------------------


@pytest.mark.parametrize("ties", [False, True], ids=["no-ties", "many-ties"])
@pytest.mark.parametrize("seed", range(40))
def test_harrell_c_index_matches_the_definition(seed, ties):
    risk, time, event = _data(seed, ties=ties)
    out = rf.harrell_c_index(risk, time, event)
    assert out.c_index == pytest.approx(harrell_from_the_definition(risk, time, event), abs=1e-12)
    assert out.estimator == ESTIMATOR_EXACT


def test_an_event_and_a_censoring_at_the_same_time_are_comparable():
    """The case the earlier oracle got wrong. Row 0 has the event at time 10, row 1 is censored at time 10, so row 1
    outlived the event and the pair counts. Two events at the same time do not."""
    out = rf.harrell_c_index(np.array([2.0, 1.0]), np.array([10.0, 10.0]), np.array([1, 0]))
    assert (out.comparable_pairs, out.concordant_pairs, out.c_index) == (1.0, 1.0, 1.0)
    both = rf.harrell_c_index(np.array([2.0, 1.0]), np.array([10.0, 10.0]), np.array([1, 1]))
    assert both.comparable_pairs == 0.0 and both.c_index == 0.5


def test_the_old_oracle_name_gives_the_exact_index():
    risk, time, event = _data(3, ties=True)
    assert rf.c_index_oracle(risk, time, event) == rf.harrell_c_index(risk, time, event)


# --- what the circuit computes -----------------------------------------------------------------------------------------


@pytest.mark.parametrize("seed", range(40))
def test_the_circuit_with_an_exact_sign_computes_harrells_index_on_data_without_tied_times(
    monkeypatch, seed
):
    """Run the circuit's own code with the cubic replaced by the exact sign. On data without tied times (or tied risks)
    it then returns Harrell's index to rounding, so the circuit forms pairs, masks padding and weights events as
    Harrell's definition does, and the gap is the cubic's alone."""
    risk, time, event = _data(seed, ties=False)

    def exact_sign(x: SlotVec) -> SlotVec:
        return SlotVec(slots=np.sign(x.slots), depth=x.depth + 2, max_depth=x.max_depth)

    monkeypatch.setattr(esc_cia, "sign_poly_d3", exact_sign)
    with_sign = esc_cia.c_index_circuit_d6(risk, time, event)
    exact = rf.harrell_c_index(risk, time, event)
    assert with_sign.c_index == pytest.approx(exact.c_index, abs=1e-9)
    assert with_sign.comparable_pairs == pytest.approx(exact.comparable_pairs, abs=1e-9)


def test_the_surrogate_is_pulled_toward_one_half():
    """A perfect ranking of five rows: Harrell's index is 1, the surrogate about 0.73. Small normalised differences
    pass through the cubic as small numbers, so a pair counts less than fully."""
    risk = np.arange(5.0)
    time = np.arange(5.0)[::-1] * 10 + 10
    event = np.ones(5)
    assert rf.harrell_c_index(risk, time, event).c_index == 1.0
    surrogate = rf.c_index_circuit_d6(risk, time, event)
    assert surrogate.c_index == pytest.approx(0.7314, abs=1e-3)
    assert surrogate.estimator == ESTIMATOR_SURROGATE


def test_the_surrogate_and_harrell_agree_on_the_side_of_one_half_when_harrell_is_far_from_it():
    """Measured property, pinned: where Harrell's index is at least 0.2 from 0.5, the surrogate is on the same side of
    0.5. The surrogate can still differ from it by a lot ."""
    checked = 0
    for seed in range(40):
        rng = np.random.default_rng(100 + seed)
        n = 20
        time = rng.exponential(100, size=n) + 1
        signal = rng.choice([-1.0, 1.0])
        risk = -signal * np.log(time) + rng.normal(scale=0.3, size=n)
        event = np.ones(n)
        exact = rf.harrell_c_index(risk, time, event).c_index
        if abs(exact - 0.5) < 0.2:
            continue
        checked += 1
        surrogate = rf.c_index_circuit_d6(risk, time, event).c_index
        assert (surrogate - 0.5) * (exact - 0.5) > 0, seed
    assert checked >= 20


# --- reports say which statistic they hold -----------------------------------------------------------------------------


@pytest.mark.parametrize("ties", [False, True], ids=["no-ties", "many-ties"])
@pytest.mark.parametrize("n", [2, 3, 5, 8, 100, 130])
def test_the_command_line_and_server_path_reports_the_exact_index(n, ties):
    """Before, a perfect ranking of 100 rows was signed as 0.663."""
    rng = np.random.default_rng(n)
    time = rng.permutation(n) + 1.0
    if ties:
        time = np.ceil(time / 3)
    event = (rng.random(n) < 0.7).astype(float)
    event[0] = 1.0
    noisy = -time + rng.normal(scale=n / 4, size=n)
    for risk in (-time, time, noisy):
        payload = {
            "risk": risk.tolist(),
            "time": time.tolist(),
            "event": event.astype(int).tolist(),
        }
        env = _audit_dispatch("concordance", payload)
        expected = harrell_from_the_definition(risk, time, event)
        assert env.result["c_index"] == pytest.approx(expected, abs=1e-12)
        assert env.result["estimator"] == ESTIMATOR_EXACT
        rf.validate_output("concordance", env.result)


def test_a_signed_surrogate_says_so():
    env = rf.envelope("concordance", rf.c_index_circuit_d6(*_data(1, ties=False)))
    assert env.result["estimator"] == ESTIMATOR_SURROGATE
    rf.validate_output("concordance", env.result)


def test_a_result_without_the_label_still_validates():
    """Reports of older versions have no `estimator`. The schema change is additive."""
    rf.validate_output(
        "concordance", {"concordant_pairs": 3.0, "comparable_pairs": 4.0, "c_index": 0.75}
    )


def test_an_unknown_label_is_refused_by_the_schema():
    with pytest.raises(rf.SchemaError):
        rf.validate_output(
            "concordance",
            {
                "concordant_pairs": 3.0,
                "comparable_pairs": 4.0,
                "c_index": 0.75,
                "estimator": "exact",
            },
        )


def _store():
    return rf.TrustStore.from_json(VEC / "trust_store_entries.json")


@pytest.mark.parametrize("name", ["v1_concordance.json", "v2_concordance.json"])
def test_the_verifier_notes_that_a_published_concordance_report_holds_the_surrogate(name):
    out = rf.verify_trusted((VEC / name).read_text(encoding="utf-8"), _store())
    assert out.verdict is rf.TrustVerdict.TRUSTED
    assert (
        "CONCORDANCE_NOT_EXACT" in out.reasons
    )  # informational: the verdict above is still TRUSTED


@pytest.mark.parametrize("name", ["v1_drift.json", "v2_fairness.json"])
def test_the_note_is_only_for_concordance(name):
    out = rf.verify_trusted((VEC / name).read_text(encoding="utf-8"), _store())
    assert "CONCORDANCE_NOT_EXACT" not in out.reasons


def test_the_verifier_notes_nothing_for_an_exact_report_and_the_note_is_no_refusal():
    signer = rf.Signer.generate(issuer="acme", key_id="acme-1")
    store = rf.TrustStore.from_dict(
        {
            "entries": {
                "acme-1": {
                    "issuer": "acme",
                    "public_key_pem": signer.public_key_pem(),
                    "status": "active",
                }
            }
        }
    )
    data = _data(2, ties=False)
    for report, noted in (
        (rf.audit_concordance(*data), False),
        (rf.c_index_circuit_d6(*data), True),
    ):
        env = rf.envelope_v2("concordance", report, signer=signer, deployment_id="d")
        out = rf.verify_trusted(env.to_json(), store)
        assert out.verdict is rf.TrustVerdict.TRUSTED
        assert ("CONCORDANCE_NOT_EXACT" in out.reasons) is noted
