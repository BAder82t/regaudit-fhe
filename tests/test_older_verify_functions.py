"""The older functions refuse what the trust store does not allow. Each case was accepted by 0.2.2."""

from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

import regaudit_fhe as rf
from regaudit_fhe import reports
from regaudit_fhe.trust import TimestampUnverified, TrustStore

NOW = datetime.now(timezone.utc)
DAY = timedelta(days=1)


def _signer(key_id: str = "k-1") -> rf.Signer:
    return rf.Signer.generate(issuer="acme", key_id=key_id)


def _entry(signer: rf.Signer, **more: Any) -> dict[str, Any]:
    return {
        "issuer": "acme",
        "public_key_pem": signer.public_key_pem(),
        "status": "active",
        **more,
    }


def _store(signer: rf.Signer, **more: Any) -> TrustStore:
    return TrustStore.from_dict({"entries": {signer.key_id: _entry(signer, **more)}})


def _report(signer: rf.Signer, **changes: Any) -> rf.AuditEnvelope:
    """A v1 report whose signer really signed ``changes``."""
    plain = rf.audit_drift([0.2, 0.3, 0.5], [0.25, 0.25, 0.5])
    data = json.loads(rf.envelope("drift", plain, signer=signer).to_json())
    data.update(changes)
    body = reports.canonical_json(reports.AuditEnvelope.from_dict(data).signed_body())
    data["receipt"]["sha256"] = hashlib.sha256(body).hexdigest()
    data["receipt"]["signature_b64"] = base64.b64encode(signer.sign(body)).decode()
    return reports.AuditEnvelope.from_dict(data)


def test_a_key_mapping_leaves_out_keys_that_are_not_active() -> None:
    signers = [_signer(f"k-{i}") for i in range(4)]
    at = (NOW - DAY).isoformat()
    store = TrustStore.from_dict(
        {
            "entries": {
                "k-0": _entry(signers[0]),
                "k-1": _entry(signers[1], status="retired", retired_at=at),
                "k-2": _entry(signers[2], status="compromised"),
                "k-3": _entry(signers[3], status="compromised", compromised_from=at),
            }
        }
    )
    assert list(store.as_legacy_dict()) == ["k-0"]
    keys = store.as_legacy_dict()
    assert rf.verify_receipt(_report(signers[0]), trusted_keys=keys)
    assert not rf.verify_receipt(_report(signers[2]), trusted_keys=keys)
    assert list(_store(signers[0], parameter_set_pin="a" * 64).as_legacy_dict()) == []


def test_a_required_timestamp_that_is_missing_is_noticed() -> None:
    signer = _signer()
    env, store = _report(signer), _store(signer)
    out = rf.verify_envelope(env, trust_store=store, require_verified_timestamp=True)
    assert out.timestamp_status == "ABSENT" and out.trust_status == "INVALID"
    with pytest.raises(TimestampUnverified):
        rf.verify_envelope_or_raise(env, trust_store=store, require_verified_timestamp=True)
    assert rf.verify_envelope(env, trust_store=store).trust_status == "TRUSTED"


def test_a_report_dated_in_the_future_does_not_get_past_the_start_date_of_a_key() -> None:
    signer = _signer()
    store = _store(signer, not_before=(NOW + DAY).isoformat())
    later = _report(signer, issued_at=(NOW + 2 * DAY).isoformat())
    assert rf.verify_envelope(later, trust_store=store).trust_status == "INVALID"
    started = _store(signer, not_before=(NOW - DAY).isoformat())
    assert rf.verify_envelope(_report(signer), trust_store=started).trust_status == "TRUSTED"


@pytest.mark.parametrize("name", ["ai_run", "made_up"])
def test_a_name_that_is_no_audit_is_refused(name: str) -> None:
    signer = _signer()
    out = rf.verify_envelope(_report(signer, primitive=name), trust_store=_store(signer))
    assert out.signature_valid and out.trust_status == "INVALID"
