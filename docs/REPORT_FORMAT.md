# Report format and JSON schemas

What a signed report contains and the schemas that describe it. The exact rules are in [TRUST_SPEC.md](TRUST_SPEC.md).

## Audit envelope

An audit result is wrapped into a regulator-facing, signed JSON envelope.
`regaudit_fhe.envelope(...)` produces `report.v1` signed with a throwaway key unless a signer is passed. `regaudit-fhe audit` produces `report.v1` signed with a throwaway key, or `report.v2` with `--signing-key`. The HTTP server's `/v1/audit/*` routes use the plaintext functions. They produce the throwaway-key `report.v1`, or a `report.v2` when the server has a [signing key](DEPLOYMENT.md#signing-with-a-real-key). `regaudit_fhe.envelope_v2(...)` produces `report.v2`. An abridged `report.v2`:

```json
{
  "schema": "regaudit-fhe.report.v2",
  "schema_version": "regaudit-fhe.report.v2",
  "algorithm_version": "0.2.1",
  "primitive": "fairness",
  "backend": "plaintext",
  "parameter_set": { "...": "..." },
  "parameter_set_hash": "6b8aedc173e2c94e…",
  "regulations": [],
  "result": { "demographic_parity_diff": 0.0, "equal_opportunity_diff": -0.333, "predictive_parity_diff": 0.5, "threshold_breached": true },
  "input_commitments": [{ "name": "y_true", "sha256": "a5c4…" }],
  "depth_budget": { "declared": 6, "consumed": 2 },
  "issued_at": "2026-10-01T12:00:00+00:00",
  "issuer": "acme-bank",
  "key_id": "acme-2026-04",
  "public_key_fingerprint": "f5a124b4…",
  "deployment_id": "prod-eu-1",
  "audit_run_id": "3f2b1c4e-5a6d-4e7f-8091-a2b3c4d5e6f7",
  "trust_policy_version": 1,
  "audience": ["regulator-a"],
  "receipt": {
    "sha256": "26af001f…",
    "signature_alg": "Ed25519",
    "signature_b64": "lVI6L7um…",
    "public_key_pem": "-----BEGIN PUBLIC KEY-----…"
  },
  "timestamps": []
}
```

Everything above `receipt` is **signed** (`audience`, `model_commitment`,
`dataset_commitment` and `dp` are optional and omitted when absent). The signature is
over a domain-separated encoding of the strict canonical JSON of that body, and the
receipt's `public_key_pem` is a convenience only: a verifier checks the signature
against the key **it** registered, never the embedded one. `timestamps` sit outside
the signature and bind a *sealed digest* of the signed body plus the signature. The
canonical test vectors under [`tests/vectors/report_v2/`](../tests/vectors/report_v2/)
pin the exact bytes. The `"consumed": 2` in this example is a value the test vector
passes; a report from the CLI says 6.

`report.v1` keeps its original canonical bytes and fields: `key_id` and the public
key live in the unsigned receipt, so a v1 report cannot bind its issuer key,
deployment or run identity. It remains verifiable, with weaker historical guarantees
documented in [docs/TRUST_SPEC.md](TRUST_SPEC.md) (Appendix C). Unsigned
SHA-256 receipts are useful for tamper evidence only.

## What `regulations` means

`regulations` is a list of labels chosen by whoever signed the report. It is empty unless they pass `regulations=` to
`envelope(...)` or `envelope_v2(...)`. A label is not a finding that a rule applies or was met, and `verify` does not act on it.
Versions 0.0.1 to 0.2.1 filled the list from `REGULATION_MAP` when nothing was passed, so labels in an older report may be
defaults that nobody chose.

## What `parameter_set` and `security_bits` mean

`parameter_set` is what the producer declared about the encryption parameters. It is signed, and a valid signature
only shows that the issuer's key signed those bytes. Nothing in the library checks the declaration, and `verify`
does not read `security_bits`.

**`security_bits` is not a measured cryptographic security level.** A valid signature does not substantiate it. It comes
from one of three places: the default, `0` for the `plaintext` backend and `128` for any other; the number behind the
`security_level` name given to `CKKSParams`; or, in versions before 0.3.0, an argument passed to
`parameter_set_from_ckks_context` or `parameter_set_from_openfhe_context`.

| Where the report came from | What it signs | How to read it |
|---|---|---|
| `regaudit-fhe audit`, the HTTP server, `envelope(...)` or `envelope_v2(...)` without a `parameter_set` | `backend: "plaintext"`, `poly_modulus_degree: 0`, an empty chain and `security_bits: 0` (`128` in 0.2.1 and earlier) | **The signed parameter set describes no encryption.** For `regaudit-fhe audit` and the HTTP server nothing was encrypted. For `envelope(...)` or `envelope_v2(...)` the same values are signed even when the calculation ran on an encrypted backend, because the default parameter set says plaintext. The older `128` was a field default, not 128-bit cryptographic protection. |
| `CKKSParams` with `HEStd_128_classic` | `128` | The chain was compared with the 128-bit limit for `N`, and in 0.3.0 and later a real context was built and the ring dimension and chain were read back from it. The TenSEAL backend builds its context at SEAL's default 128-bit level and is shown to refuse above that limit. The report still cannot show that the producer used that context. |
| `CKKSParams` with `HEStd_192_classic` or `HEStd_256_classic`, before 0.3.0 | `192` or `256` | **May exceed what the parameters support.** TenSEAL gives no way to ask for these levels, and at `N = 2^14` the default 360-bit chain is above the SEAL limits for them (305 and 237 bits). Do not rely on the number. From 0.3.0 `CKKSParams` refuses these levels. |
| `parameter_set_from_ckks_context`, before 0.3.0 | The caller's level, a fixed default chain, and `poly_modulus_degree` from the wrapper object | Not read from the context. From 0.3.0 the ring dimension, chain and scale are read from the context, and the level must be the one the backend is shown to enforce. |
| `parameter_set_from_openfhe_context`, before 0.3.0 | The caller's level, twice the batch size as `poly_modulus_degree`, and an empty chain | Not read from the context. From 0.3.0 the ring dimension is read from the context and the chain is still signed empty. The level is the 128 the builder requests. **Not run against a real OpenFHE.** |

Reports signed before 0.3.0 with a `192` or `256`, or by the two functions above, cannot be told from correct ones by
looking at the report. The signed numbers are whatever the producer's code wrote.

Verifying a report does not show that FHE execution occurred. `backend` is also a declaration. See
[SIGN_AND_VERIFY.md](SIGN_AND_VERIFY.md) for what a `TRUSTED` verdict does and does not say.

**Reading existing reports.** A report that signs `backend: "plaintext"` with `security_bits: 128` makes no claim of
encryption, whatever the number says, and it does not show that none took place. Every published version from 0.0.2 to 0.2.1 signs it this way
by default, so show such a report as "declares a plaintext backend" with "Encrypted execution not established.", and never as "128-bit".
Later versions sign `0` there and refuse to sign anything else for `plaintext`. Both numbers verify with the same result.

**If you validate reports with your own copy of the JSON Schemas, update it.** The schemas published up to 0.2.1 require at least `128`
and so refuse a plain report that states `0`. The current ones allow `0` for the `plaintext` backend only, and still accept older reports.

## How a verdict labels what a report claims

Verifier output (the CLI's stderr, `--response-format v2`, `POST /v1/verify?response_format=v2` and the portal) separates
seven kinds of statement. The labels are wording only. They are produced by `regaudit_fhe.claim_labels` from the parsed report,
they never change `accepted`, `trust_status`, a reason code or an exit code, and they add nothing to the default JSON.

| Kind | What it says today |
|---|---|
| Execution mode observed by a trusted component | None. No signed field and no independent check records an execution mode |
| Execution mode declared in the report | The report declares a plaintext backend, declares an FHE backend (named), names an unrecognised backend, or names none. A declaration by the signer, not an observation |
| Execution mode established from the available evidence | Cannot be established. **Encrypted execution not established.** |
| Cryptographic configuration | `backend`, `security_bits`, `multiplicative_depth` and the rest are values the signer declared |
| Authenticated report content | Who signed these exact bytes, if a trust store you control names the key. Not that the content is true |
| Independently established computational properties | None |
| Unsupported or unverified claims | That the computation ran encrypted, that results are correct, that privacy holds, that any regulation is met |

Two rules go with it. First, **a signed report can authenticate a claim without proving that claim is true**, and successful FHE
tests in this repository do not by themselves prove that an arbitrary signed report was produced through FHE. Second, the absence
of encrypted-execution evidence is "not established", never "plaintext". Parameters such as `security_bits` or a depth of 6
are not read as evidence of FHE in either direction. Every verdict today carries "Encrypted execution not established.", because
no signed field establishes encrypted execution. A later report version could add one with a stated basis; until then these
labels are the whole answer.

## JSON schemas

Every primitive input, primitive output, and the audit envelope itself
ships with a Draft-2020-12 JSON Schema under [`schemas/`](../schemas/) (the copy inside the installed package is `src/regaudit_fhe/schemas/`; a test keeps the two byte-identical).
Auditors and integrators can pin specific schema versions and reject
payloads that do not conform.

```bash
regaudit-fhe schema --list
regaudit-fhe schema fairness.input
regaudit-fhe schema envelope        # report.v1
regaudit-fhe schema envelope.v2     # report.v2
```

The CLI and HTTP server validate every request body against the
matching schema before invoking the audit primitive; failures return
HTTP 422 / CLI exit-code 2 with a structured pointer to the offending
field. Programmatic access:

```python
import regaudit_fhe as rf

rf.list_schemas()  # all 14 names
rf.load_schema("fairness.input")  # raw schema dict
rf.validate_input("fairness", payload)  # raises rf.SchemaError on bad input
rf.validate_envelope(env_dict)  # check a report.v1 envelope
rf.validate_envelope_v2(env_dict)  # check a report.v2 envelope
```
