"""regaudit-fhe — regulatory audit primitives with a plaintext model and an optional CKKS backend.

A single import surface gives access to all six audit primitives. Each
primitive exposes a plaintext oracle (for testing and reference) and a
depth-budgeted slot-vector circuit that mirrors the encrypted execution
under CKKS in the optional library backend. The command line and the HTTP
server run the plaintext path.

Example
-------
>>> import numpy as np
>>> from regaudit_fhe import audit_fairness
>>> y_true = np.array([1, 0, 1, 1, 0, 1, 0, 0], dtype=float)
>>> y_pred = np.array([1, 0, 1, 0, 0, 1, 1, 0], dtype=float)
>>> group_a = np.array([1, 1, 1, 1, 0, 0, 0, 0], dtype=float)
>>> group_b = 1.0 - group_a
>>> report = audit_fairness(y_true, y_pred, group_a, group_b)
>>> report.threshold_breached
False

Copyright (C) 2026 VaultBytes Innovations Ltd
Licensed under AGPL-3.0-or-later.
"""

from __future__ import annotations

from . import dp, ecmd_jps, ecp_qssp, egf_imss, esc_cia, etk_fpa_hbc, ew1_cdsf, reports, schemas
from ._slot import MAX_DEPTH, DepthBudgetExceeded, SlotVec
from .canonical import CanonicalError
from .dp import (
    DPError,
    DPSpec,
    PrivacyAccountant,
    privatize_report,
    privatize_value,
)
from .ecmd_jps import DisagreementReport, disagreement_circuit_d6, disagreement_oracle
from .ecp_qssp import ConformalReport, conformal_circuit_d6, conformal_oracle
from .egf_imss import FairnessReport, fairness_circuit_d6, fairness_oracle
from .esc_cia import CIndexReport, c_index_circuit_d6, c_index_oracle, harrell_c_index
from .etk_fpa_hbc import ProvenanceReport, topk_provenance_circuit_d6, topk_provenance_oracle
from .ew1_cdsf import DriftReport, cvm_oracle, w1_circuit_d6, w1_oracle
from .replay import InMemoryReplayCache, ReplayStateError, SqliteReplayCache
from .report_v2 import (
    AuditEnvelopeV2,
    EnvelopeFormatError,
    envelope_v2,
    parse_envelope,
    parse_envelope_strict,
)
from .reports import (
    REGULATION_MAP,
    AuditEnvelope,
    CallableKeyProvider,
    KeyProvider,
    ParameterSet,
    Signer,
    TimestampAuthority,
    VerificationOutcome,
    canonical_json,
    commit_input,
    commitments_for,
    envelope,
    verify_envelope,
    verify_envelope_or_raise,
    verify_receipt,
)
from .schemas import (
    SchemaError,
    list_schemas,
    load_schema,
    validate,
    validate_envelope,
    validate_envelope_v2,
    validate_input,
    validate_output,
)
from .trust import (
    EnvelopeVerificationError,
    HashMismatch,
    InvalidSignature,
    KeyEntry,
    RevokedIssuer,
    TimestampInvalid,
    TimestampUnverified,
    TrustStore,
    TrustStoreError,
    UntrustedIssuer,
    WrongParameterSet,
)
from .trusted import TrustedVerification, TrustVerdict, verify_trusted
from .verification import (
    PolicyError,
    TimestampEvidence,
    TrustHistory,
    VerificationPolicy,
    VerificationResult,
    VerificationUnavailable,
)
from .verification import verify as verify_report

__version__ = "0.3.0.dev0"


audit_fairness = fairness_circuit_d6
audit_provenance = topk_provenance_circuit_d6
audit_concordance = (
    harrell_c_index  # exact; c_index_circuit_d6 is the surrogate that the encrypted path computes
)
audit_calibration = conformal_circuit_d6
audit_drift = w1_circuit_d6
audit_disagreement = disagreement_circuit_d6


__all__ = [
    "MAX_DEPTH",
    "REGULATION_MAP",
    "AuditEnvelope",
    "AuditEnvelopeV2",
    "CIndexReport",
    "CallableKeyProvider",
    "CanonicalError",
    "ConformalReport",
    "DPError",
    "DPSpec",
    "DepthBudgetExceeded",
    "DisagreementReport",
    "DriftReport",
    "EnvelopeFormatError",
    "EnvelopeVerificationError",
    "FairnessReport",
    "HashMismatch",
    "InMemoryReplayCache",
    "InvalidSignature",
    "KeyEntry",
    "KeyProvider",
    "ParameterSet",
    "PolicyError",
    "PrivacyAccountant",
    "ProvenanceReport",
    "ReplayStateError",
    "RevokedIssuer",
    "SchemaError",
    "Signer",
    "SlotVec",
    "SqliteReplayCache",
    "TimestampAuthority",
    "TimestampEvidence",
    "TimestampInvalid",
    "TimestampUnverified",
    "TrustHistory",
    "TrustStore",
    "TrustStoreError",
    "TrustVerdict",
    "TrustedVerification",
    "UntrustedIssuer",
    "VerificationOutcome",
    "VerificationPolicy",
    "VerificationResult",
    "VerificationUnavailable",
    "WrongParameterSet",
    "__version__",
    "audit_calibration",
    "audit_concordance",
    "audit_disagreement",
    "audit_drift",
    "audit_fairness",
    "audit_provenance",
    "c_index_circuit_d6",
    "c_index_oracle",
    "canonical_json",
    "commit_input",
    "commitments_for",
    "conformal_circuit_d6",
    "conformal_oracle",
    "cvm_oracle",
    "disagreement_circuit_d6",
    "disagreement_oracle",
    "dp",
    "ecmd_jps",
    "ecp_qssp",
    "egf_imss",
    "envelope",
    "envelope_v2",
    "esc_cia",
    "etk_fpa_hbc",
    "ew1_cdsf",
    "fairness_circuit_d6",
    "fairness_oracle",
    "list_schemas",
    "load_schema",
    "parse_envelope",
    "parse_envelope_strict",
    "privatize_report",
    "privatize_value",
    "reports",
    "schemas",
    "topk_provenance_circuit_d6",
    "topk_provenance_oracle",
    "validate",
    "validate_envelope",
    "validate_envelope_v2",
    "validate_input",
    "validate_output",
    "verify_envelope",
    "verify_envelope_or_raise",
    "verify_receipt",
    "verify_report",
    "verify_trusted",
    "w1_circuit_d6",
    "w1_oracle",
]
