# regaudit-fhe

Signed, checkable evidence for AI audits: run fairness, drift and other checks on a model, sign the result, and let a reviewer verify it against keys they chose.

[![ci](https://github.com/BAder82t/regaudit-fhe/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/BAder82t/regaudit-fhe/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/regaudit-fhe.svg)](https://pypi.org/project/regaudit-fhe/)
[![Python](https://img.shields.io/pypi/pyversions/regaudit-fhe.svg)](https://pypi.org/project/regaudit-fhe/)
[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](https://github.com/BAder82t/regaudit-fhe/blob/master/LICENSE)

<picture>
  <source media="(prefers-reduced-motion: reduce)" srcset="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/flagship-wide.png">
  <img src="https://github.com/BAder82t/regaudit-fhe/releases/download/media-2026-12-25/flagship.gif" width="1200" alt="Animation: a model supplier audits a synthetic credit model with regaudit-fhe's audit_fairness on 2,000 synthetic applicants, puts the model digest, the dataset digest and the results into one evidence document and signs it with Ed25519. A buyer who enrolled the supplier's key beforehand verifies it with its own trust store: TRUSTED. A note says a signature proves who signed and that nothing changed, not that the numbers are true.">
</picture>

<sub>A real run of regaudit-fhe 0.2.1 on synthetic data. [More demonstrations](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEMOS.md).</sub>

**The problem.** When a company says its AI system was audited, the reviewer usually gets a PDF and has to take its word.

**Who it is for.** A company that has to show audit results about its AI system, and the regulator, auditor or customer who receives them.

**What it does.** It runs six calculations on the numbers you give it (fairness, provenance, concordance, calibration, drift and disagreement), signs each result, and lets the reviewer check who signed it and whether it was changed afterwards, using a list of keys the reviewer approved.

**The main limit.** A signature shows who signed a claim. It does not show that the claim is true, that anything ran encrypted, or that any law or regulation is met.

## Try it

Python 3.10 or newer. Both roles run in one folder here; in real use the private key stays with the company and the reviewer keeps the trust list.

```bash
pip install regaudit-fhe

# The company, once: make a long-lived key. This prints the key's fingerprint.
regaudit-fhe keygen --key-id acme-2026 --issuer acme --private-key acme.pem --public-key acme.pub

# The company, per audit: run the calculation and sign the result
echo '{"y_true":[1,0,1,1],"y_pred":[1,0,0,0],"group_a":[1,1,0,0],"group_b":[0,0,1,1]}' > input.json
regaudit-fhe audit fairness -i input.json -o report.json \
  --signing-key acme.pem --key-id acme-2026 --issuer acme --deployment-id prod-1

# The reviewer, once: approve the key. Replace FINGERPRINT with the value keygen printed.
regaudit-fhe trust add --store trust_store.json --key-id acme-2026 --issuer acme \
  --public-key acme.pub --fingerprint FINGERPRINT

# The reviewer, per report: exit 0 only if it is accepted
regaudit-fhe verify -i report.json --trusted-keys trust_store.json
```

If `trust add` says the folder is writable by group or others, run `chmod g-w .` in it first. From 0.3.0 the trust store is refused in a folder other accounts can change, and some Linux systems create folders that way.

The reviewer should get the public key and fingerprint over a channel they trust, never from a report. The [command line guide](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/CLI.md) has every option.

## What is in it

- **Six audit calculations:** fairness, provenance, concordance, calibration, drift and disagreement, with plaintext as the default.
- **Signed reports:** with your own signing key, a result goes into a `report.v2` envelope signed with Ed25519, naming the issuer, the key and, if you set it, the audience. Without one, the command line and the server sign `report.v1` with a throwaway key.
- **Verification on the reviewer's terms:** a report is accepted only if its key is on the reviewer's own trust list and the policy checks pass. Tampered reports and unknown issuers are refused, with a reason code.
- **Command line, Python library, HTTP server and a local browser portal** (the portal is experimental).
- **Optional local replay checking and a maximum report age**, off by default.
- **An optional, experimental CKKS backend** for running the calculations on encrypted data. Today one process holds the key, so it is not a setup where the data holder and the evaluator are different parties.

> **Status.** This is a reference implementation and the verification core is a candidate. It has not had any independent external security audit. It does not make anything compliant. A report would be technical evidence that may be used to support a workflow for compliance. See [what is and isn't validated](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/STATUS.md) and [the compliance scope](https://github.com/BAder82t/regaudit-fhe/blob/master/COMPLIANCE.md).

## Install options

```bash
pip install regaudit-fhe                # audit, sign, verify, CLI (Python 3.10 or newer)
pip install "regaudit-fhe[fhe]"         # optional: the experimental TenSEAL CKKS backend
pip install "regaudit-fhe[server]"      # optional: the HTTP server
```

All the options are in [Installing and developing](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEVELOPMENT.md).

## Sign and verify a report

```python
import numpy as np
import regaudit_fhe as rf

# The company: audit and sign. Use a long-lived key in a KMS or HSM in production.
y_true = np.array([1, 0, 1, 1, 0, 1, 0, 0], dtype=float)
y_pred = np.array([1, 0, 1, 0, 0, 1, 1, 0], dtype=float)
group_a = np.array([1, 1, 1, 1, 0, 0, 0, 0], dtype=float)
report = rf.audit_fairness(y_true, y_pred, group_a, 1.0 - group_a, threshold=0.1)

signer = rf.Signer.generate(issuer="acme-bank", key_id="acme-2026-04")
text = rf.envelope_v2("fairness", report, signer=signer, deployment_id="prod-eu-1",
                      audience=["regulator-a"]).to_json()

# The regulator: check it against keys it approved. Get the public key out of band, never from a report.
trust_store = rf.TrustStore.from_dict({"entries": {"acme-2026-04": {
    "issuer": "acme-bank", "public_key_pem": signer.public_key_pem(), "status": "active"}}})
policy = rf.VerificationPolicy(trust_store=trust_store, verifier_id="regulator-a")
result = rf.verify_report(rf.parse_envelope(text), policy)
print(result.accepted, result.trust_status, result.blocking_reasons)
```

The [command line](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/CLI.md) does the same thing, and [this example](https://github.com/BAder82t/regaudit-fhe/blob/master/examples/strict_verification_quickstart.py) also shows forged and tampered reports. The example needs regaudit-fhe 0.3.0 or later: with 0.2.1 it stops at `import regaudit_fhe.claim_labels`. A source install of this repository has that module, see [Installing and developing](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEVELOPMENT.md).

## What the answer means

The reviewer keeps their own list of approved keys, called the trust store. A report cannot add itself to this list. The verifier checks the report against it and gives one of three answers.

| Answer | In plain words | What to do |
| --- | --- | --- |
| `TRUSTED` | An approved key signed it, it has not been altered, and every rule you set was met. | Treat the signed claims as made by an enrolled key. This does not show that the audit is correct, that encryption was used, or that the report is unused elsewhere. |
| `SELF_SIGNED_ONLY` | It has not been altered, but you gave no list of approved keys, so you cannot tell who signed it. | Do not rely on it. |
| `INVALID` | It was altered, or the key is unknown, revoked or out of scope, or it is too old, replayed, or breaks a rule. | Reject it. `blocking_reasons` says why. |

**Keep this in view:** A signed report can authenticate a claim without proving the claim is true. Successful FHE tests do not prove that an arbitrary signed report was produced through FHE.

Even `TRUSTED` says only that a key in your trust store signed the report, within its scope, with every policy rule met. A signature shows authenticity of the signed claim, not computational correctness. It doesn't say that the audit is correct and it doesn't show that the calculation was done using FHE. The `security_bits` and parameter fields are what the signer configured or declared, not a measured or achieved security level. The timestamp in a report is the signer's claim, not a trusted time.

A report will contain the public key that can check its own signature. Anyone can make a report where the signature is consistent. Only a key that you registered beforehand will tell you who has signed the report. Decide on `result.accepted` or the exit code. Don't use the older `valid` field.

`regaudit-fhe verify` exits **0 only when the report is accepted**:

| Exit | Meaning |
| ---- | ------- |
| `0` | Accepted (`TRUSTED`). |
| `1` | A well-formed report refused by policy. |
| `2` | Invalid input, wrong usage or an incompatible combination of options. |
| `3` | A trust or verification resource you specified is unavailable or unusable. |

## What a report looks like

```json
{
  "schema": "regaudit-fhe.report.v2",
  "algorithm_version": "0.2.1",
  "primitive": "fairness",
  "backend": "plaintext",
  "result": { "demographic_parity_diff": 0.0, "equal_opportunity_diff": -0.333, "predictive_parity_diff": 0.5, "threshold_breached": true },
  "issuer": "acme-bank",
  "key_id": "acme-2026-04",
  "receipt": { "sha256": "26af001f…", "signature_alg": "Ed25519", "signature_b64": "lVI6L7um…" }
}
```

This is abridged. The full format is in [Report format and JSON schemas](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/REPORT_FORMAT.md).

## Encrypted calculation (optional, experimental)

You do not need encryption to sign or verify a report. The calculations run on plaintext by default, and the command line and the HTTP server only run that plaintext path. The HTTP server's `/v1/audit/*` routes call the plaintext functions and sign with an ephemeral key generated for each request, so the report is self-signed `report.v1`, unless you [configure a signing key](docs/DEPLOYMENT.md#signing-with-a-real-key) (unreleased). No encrypted path exists in the server.

An optional library backend (`[fhe]`) can run the calculations on CKKS encrypted data. In its current form, the same process holds the key and sees both the inputs and the result. This is not yet a deployment where the data holder and the evaluator are different parties. The encrypted backend is experimental and has not been independently qualified. See [Primitives](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/PRIMITIVES.md#encrypted-execution-needs-fhe).

## Evidence Verification Portal (experimental)

The [Evidence Verification Portal](https://github.com/BAder82t/regaudit-fhe/blob/master/portal/README.md) is a local browser page for checking a signed report without the command line. It is experimental. It calls the published `regaudit-fhe` 0.2.1 verifier, listens on `127.0.0.1` only and has no sign-in. It is not a regulatory certification and not proof of encrypted computation. Signature verification does not verify that any FHE (encrypted) computation was executed. [Screenshots and what the verdict means](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/PORTAL.md).

### Portal security limitation, published v0.2.1

Published regaudit-fhe v0.2.1 does not enforce the strict filesystem ownership and writable-permission protections for local trust-store and replay-state files introduced in the unreleased 0.3.0 source.

Users with sufficient filesystem access may be able to modify those files. A valid report signature does not prove that the signing key was enrolled by an authenticated administrator.

These protections are not included in the published v0.2.1 package. Do not rely on that version for security guarantees requiring them.

## Limits to know first

Replay detection is local to the verifier's own store. `RECORDED_LOCAL` means that this report was recorded in this store. `replay_durable` would indicate if this record would survive a restart. The storage check behind that is in the unreleased 0.3.0 source and not in published v0.2.1. This is not global single-use protection.

A report signed with a retired or compromised key will be refused by default. Accepting one would need authenticated evidence that the signing time was strictly earlier than the retirement or compromise time. This release cannot authenticate a trust history.

`report.v1` is still verified but the `confidential` and `high-assurance` profiles refuse it due to the lack of a signed run id. Use `report.v2` for new work.

Version 0.2.3 fixes [wrong concordance and fairness results and several security gaps](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/wrong-results-and-limits-0.2.2.md) in 0.2.2 and earlier. **Compute concordance results from earlier versions again.** Version 0.2.2 fixes [server resource limits and a way around a parameter-set pin](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/server-limits-and-parameter-pin-0.2.1.md) in 0.2.1 and earlier. Four limitations of version 0.2.1, which also apply to 0.2.2 and 0.2.3, have their own advisory: [issuer attribution](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/issuer-attribution-0.2.1.md), [replay protection](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/replay-limitations-0.2.1.md), [trust store file permissions](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/trust-store-permissions-0.2.1.md) and [replay file permissions](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/advisories/replay-file-permissions-0.2.1.md).

The 0.1.1 and 0.2.0 release records use wording about review ("waived") that can be misread. An [erratum](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/releases/ERRATUM_2026-11-19_REVIEW_WAIVER_WORDING.md) explains what that wording does and does not mean. The records themselves are unchanged.

## Documentation

| Read this | For |
| --- | --- |
| [Walkthrough](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/WALKTHROUGH.md) | A hands-on run from key to verdict, with real output. |
| [Demonstrations](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEMOS.md) | Short animations of real runs: signing, tamper detection, the six calculations, encrypted fairness. |
| [Signing and verifying](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/SIGN_AND_VERIFY.md) | The trust rules, reading a result, the older API, verifying over HTTP. |
| [Command line](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/CLI.md) | Commands, options, full exit codes, server notes. |
| [Portal](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/PORTAL.md) | Screenshots of the experimental browser portal and the limits of its verdict. |
| [Primitives](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/PRIMITIVES.md) | The six calculations, depth, encrypted execution, benchmarks. |
| [Report format](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/REPORT_FORMAT.md) | The signed report and the JSON schemas. |
| [Status](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/STATUS.md) | What is checked, what is not provided, what ships. |
| [White paper](https://github.com/BAder82t/regaudit-fhe/blob/master/whitepaper/regaudit_fhe_whitepaper.pdf) | It describes v0.0.7 and is out of date. Where it differs from this documentation, this documentation applies. |
| [Compliance](https://github.com/BAder82t/regaudit-fhe/blob/master/COMPLIANCE.md) | What each calculation does not prove, by regulation. |
| [Threat model](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/THREAT_MODEL.md), [Trust specification](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/TRUST_SPEC.md) | The security model and the exact rules. |
| [Deployment](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEPLOYMENT.md) | Running the server. Read this before exposing it. |
| [Development](https://github.com/BAder82t/regaudit-fhe/blob/master/docs/DEVELOPMENT.md), [Examples](https://github.com/BAder82t/regaudit-fhe/blob/master/examples/README.md) | Install options, code layout, runnable flows. |
| [Changelog](https://github.com/BAder82t/regaudit-fhe/blob/master/CHANGELOG.md), [Security](https://github.com/BAder82t/regaudit-fhe/blob/master/SECURITY.md) | Changes, and how to report a vulnerability. |

## Related VaultBytes projects

- [fairlearn-fhe](https://github.com/BAder82t/fairlearn-fhe): Fairlearn metrics on encrypted predictions.
- [BHDR](https://github.com/BAder82t/bhdr-encrypted-shap): Kernel SHAP regression under CKKS, with its paper.
- [FHE Oracle](https://github.com/BAder82t/fhe-oracle-oss): searches for inputs where an encrypted program diverges from its plaintext reference.

All projects are listed in the [VaultBytes open-source index](https://github.com/BAder82t/vaultbytes-oss).

## License

Maintained by **VaultBytes Innovations Ltd**. **Dual-licensed**: AGPL-3.0-or-later (default, see [LICENSE](https://github.com/BAder82t/regaudit-fhe/blob/master/LICENSE)) or the **VaultBytes Commercial License** for deployments where AGPL is not workable (see [LICENSE-COMMERCIAL.md](https://github.com/BAder82t/regaudit-fhe/blob/master/LICENSE-COMMERCIAL.md), contact **b@vaultbytes.com**). Contributions are not accepted, see [CONTRIBUTING.md](https://github.com/BAder82t/regaudit-fhe/blob/master/CONTRIBUTING.md).
