# Compliance scope and limits

> **Read this before citing `regaudit-fhe` in any compliance, audit,
> conformity, or filing context.** It states what the library produces
> and — equally important — what it does NOT produce.

---

## What the library is

`regaudit-fhe` produces **technical evidence**: numerical scalars,
boolean breach indicators, depth-budget
declarations, a declared precision-loss bound that is a parameter and not a
measured error, and Ed25519-signed audit envelopes. A signature shows that a
key signed the claim. It does not show that the computation was correct, that
encryption was used, or that the stated security parameters were achieved. The artefacts are
designed to fit into compliance workflows but **do not constitute
compliance, certification, conformity assessment, or regulatory
acceptance** by themselves.

Three limits apply to every row below. Replay checks are local to one
verifier's store, not distributed single-use protection. A timestamp in a
report is the signer's claim, not a trusted time. The optional
differential-privacy layer records epsilon, delta and sensitivity that the
caller declares. Nothing derives or validates the sensitivity, and the library
makes no differential-privacy guarantee.

A regulator, auditor, conformity-assessment body, or licensed
attorney decides whether a given audit envelope satisfies a given
regulatory requirement. The library cannot make that decision and
does not attempt to.

---

## Mapping primitives to regulations

The calculations run on plaintext. That is the only path of the command line,
the HTTP server and the default library functions. The **Encrypted version**
column names the optional `regaudit_fhe.fhe` library function for a row, where
one exists. Those functions are experimental, have not been independently
qualified, take plaintext inputs and decrypt in the same process. "None" means
that nothing in the row has an encrypted implementation. Signing, verification,
hashing and input commitments are never done under encryption.

The table below is the binding scope statement. Anything not listed is
out of scope. Items in the **What the library does NOT prove** column
must be addressed by other parts of the deployment (legal review,
governance, validation studies, regulator submissions, etc.).

| Regulation | Requirement area | What `regaudit-fhe` computes | Encrypted version | What it does NOT prove |
| --- | --- | --- | --- | --- |
| **NYC Local Law 144** | Bias audit for HR-AI tools. | Demographic-parity, equal-opportunity and predictive-parity disparity values between two protected groups. | Optional, experimental: `fairness_encrypted`. | Legal compliance with LL144. Independent-auditor designation. Public bias-audit posting requirements. Notice-to-candidate obligations. |
| **EU AI Act, Article 10** | Data and data-governance. | Top-K training-data-provenance histogram; input-commitment hashes that record which inputs were used. | Optional, experimental: `topk_provenance_encrypted` (histogram only). | Conformity assessment. Lawful basis for training-data processing. Demonstrated representativeness or relevance of the training set. |
| **EU AI Act, Article 15** | Accuracy, robustness, post-market monitoring. | Drift, calibration, fairness and disagreement values; signed reports for record-keeping. | Optional, experimental: `w1_encrypted`, `conformal_encrypted`, `fairness_encrypted`, `disagreement_encrypted`. | Robustness testing. Accuracy benchmarks against the regulator's reference dataset. The Article 17 quality-management system. |
| **EU AI Act, Article 17** | Quality management system. | Schema- and signature-pinned report records that a QMS can ingest. | None. | The QMS process itself. Document-control. Change-management. Training records. |
| **Colorado AI Act** | Algorithmic-decision impact assessment. | The same disparity values as NYC LL144. | Optional, experimental: `fairness_encrypted`. | Impact assessment under §6-1-1701 et seq. Consumer disclosures. Risk-management programme. |
| **CFPB algorithmic-discrimination guidance** | Adverse-action consistency. | Disparity values at the decision boundary. | Optional, experimental: `fairness_encrypted`. | Reg B / ECOA compliance. Adverse-action notice content. Reasons-for-denial accuracy. |
| **FDA SaMD Predetermined Change-Control Plan (PCCP)** | Post-market AI/ML monitoring. | Concordance (C-index), calibration, drift and disagreement values. | Optional, experimental: `c_index_encrypted` (TenSEAL only), `conformal_encrypted`, `w1_encrypted`, `disagreement_encrypted`. | FDA acceptance of a specific PCCP submission. Clinical validation. Substantial-equivalence determinations. SaMD risk classification. |
| **FDA AI-SaMD UQ guidance** | Distribution-free uncertainty quantification. | Conformal-prediction-set bitmask. | Optional, experimental: `conformal_encrypted`. | Validation of the calibration set. Coverage-guarantee proofs in the regulatory submission. |
| **EMA AI guidance** | Survival-AI performance attestation. | Concordance value. | Optional, experimental: `c_index_encrypted` (TenSEAL only). | Marketing authorisation. Pharmacovigilance reporting. Real-world-evidence study design. |
| **OCC Supervisory Letter SR 11-7** | Model risk management. | Cross-model disagreement (champion-vs-challenger). | Optional, experimental: `disagreement_encrypted`. | Independent model validation. Effective challenge. Internal audit findings. The SR 11-7 attestation itself. |
| **HIPAA** | PHI minimum necessary. | No PHI control. The HTTP server and the default path process inputs in plaintext. The encrypted functions take plaintext inputs and decrypt in the same process. This library alone does not keep PHI from the host that runs it. | Optional, experimental: the six functions, with the limits above. | A HIPAA Security Rule risk assessment. Business-associate agreements. Breach-notification programme. |
| **GDPR, Article 22** | Algorithmic-decision review. | Attribution-bucket histograms feeding a manual review process. | Optional, experimental: `topk_provenance_encrypted`. | The right-to-explanation as interpreted in your jurisdiction. Lawful basis under Article 6. Data-protection impact assessment. |
| **21 CFR Part 11** | Electronic records and signatures. | Ed25519-signed reports with SHA-256 canonical receipts. | None. | Validated electronic-signature programme under §11.10. Computer-system-validation lifecycle. |
| **ISO/IEC 23053** | Trustworthy AI framework. | Calibration, concordance and drift values that relate to topics in ISO/IEC 23053. No mapping to its controls has been made. | Optional, experimental: `conformal_encrypted`, `c_index_encrypted` (TenSEAL only), `w1_encrypted`. | ISO 23053 certification. Management-system audit. |
| **UNECE WP.29** | UQ for autonomous-vehicle AI. | Conformal-prediction-set bitmask. | Optional, experimental: `conformal_encrypted`. | Type-approval of the AV system. Cybersecurity Management System (CSMS) audit under R155. |
| **Basel III model risk** | Distribution-shift evidence for credit models. | Drift value over input-feature histograms. | Optional, experimental: `w1_encrypted`. | The Basel III internal-models approval. Capital-floor calculation. Backtesting framework. |

---

## What "audit" means in this library

Inside `regaudit-fhe`, **audit** is an engineering term: a numerical
computation, run on plaintext by default, whose result can be signed. It is
**not**:

- A statutory audit under company-law definitions.
- A regulatory inspection.
- A professional engagement under any auditing standard
  (ISA, GAAS, ISAE 3000, AT-C 105, …).
- A "fairness audit" within the NYC DCWP definition unless conducted
  by an independent auditor of the buyer's choosing under §1-22 et seq.
- A SOC 2 or ISO 27001 control test.

The artefact (signed audit envelope) **may be evidence used by**
those regulated processes, but the library does not perform them.

---

## Recommended language for marketing and contracts

When citing `regaudit-fhe` in marketing, customer collateral, or
contracts, prefer language that makes the scope explicit:

- ✓ "Our pipeline produces technical evidence supporting the NYC LL144
   bias-audit workflow using `regaudit-fhe`."
- ✓ "We submit cryptographically signed drift-monitoring envelopes
   monthly under our FDA SaMD predetermined-change-control plan."
- ✗ "Our system is NYC LL144 / EU AI Act / FDA SaMD compliant."
- ✗ "We are certified under EU AI Act Article 17."
- ✗ "Our audit is a regulator-recognised conformity assessment."

The first set is defensible. The second set isn't, regardless of what
the library outputs — only the regulator or accredited body can grant
those statuses.

This list used to include "All disparity primitives run end-to-end under CKKS
encryption with 128-bit IND-CPA security; per-row labels are never decrypted."
That wording is withdrawn. The CLI, the server and the default path run on
plaintext and sign `security_bits: 0`. Reports from 0.2.1 and earlier state
`128` there, which was a field default and not a security level. The encrypted functions decrypt in the same process, and a
report's `security_bits` is a declaration that nothing measures. See
`docs/REPORT_FORMAT.md`.

---

## When in doubt

Ask qualified counsel. The library cannot be the source of truth for
compliance status. It can only produce repeatable, signed,
parameter-bound technical evidence that compliance professionals then
use as one input to their decision.

For commercial terms, contact **b@vaultbytes.com**. Nothing in this
repository maps a deployment to a regulatory requirement.
