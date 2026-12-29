# Predicate type: AI evaluation run (`ai-run`) v2

Type URI: `https://github.com/BAder82t/regaudit-fhe/tree/master/docs/predicates/ai-run/v2`

Version: 2.0.0-draft

Predicate Name: ai-run

> **Status: draft.** regaudit-fhe can produce and verify this predicate (`regaudit_fhe.ai_run_v2`), but it is in
> no published release. Fields and rules may still change. Release candidate 6 of 0.3.0 has it as a draft, next to the
> `ai_run` format v1: a `regaudit-fhe.report.v2` envelope with `primitive` `ai_run` (see
> [Changelog and migrations](#changelog-and-migrations)). Earlier candidates have v1 only.

## Purpose

An issuer (a model developer, a vendor or an outside evaluator) states, under its own signing key, that it
evaluated a model with a given digest, on inputs with given digests, and obtained these metric values.

A verifier that holds the issuer's public key in its trust store can check:

- who made the statement and that it has not changed since it was signed;
- that it is about the model the verifier has, by comparing digests;
- when it existed, if a timestamp token is attached;
- whom it was meant for, and whether this verifier has seen it before.

The statement does **not** establish that the values are true, that the evaluation ran as described, that the
named inputs were the ones used, or that the model is fit for any purpose. The verifier does not fetch the model
or the data and does not re-run anything. A valid statement is attribution of a claim. It is not certification,
an audit or regulatory approval, and it carries no regulation mapping.

## Use Cases

1. A vendor gives a buyer a signed accuracy figure for model digest X on a public test split with digest Y. The
   buyer verifies it against the vendor's pinned key and applies its own minimum, for example with
   `regaudit_fhe.evidence_policy.evaluate_evidence`.
2. The buyer later receives the model weights, computes their SHA-256 and checks that it equals the subject
   digest. The figure is then known to be about those weights, though not known to be true.
3. An outside evaluator signs results for a model it does not own. The buyer trusts the evaluator's key and not the
   vendor's.

Existing predicates do not cover this. Test Result v0.1 records pass, warn or fail and lists of test names, with
no metric values. SLSA Verification Summary and Simple Verification Result record a verifier's verdict against a
policy, not an issuer's measurements. OpenSSF model signing covers the integrity of model files only.

## Prerequisites

- in-toto Attestation Framework v1: Statement, ResourceDescriptor, DigestSet.
- DSSE v1.0.2 (Dead Simple Signing Envelope).
- Ed25519 as defined in RFC 8032, the pure variant, not Ed25519ph.
- RFC 3339 timestamps, RFC 9562 UUIDs, RFC 3161 time-stamp tokens for the optional timestamps.
- regaudit-fhe's trust store and verification rules, described in [TRUST_SPEC.md](../../../TRUST_SPEC.md).

## Model

There are three roles. The **issuer** runs or commissions the evaluation and signs the statement. The
**verifier** (usually a buyer) holds a trust store with the issuer's key and decides whether to rely on the
statement. An optional **time-stamping authority** attests that the signed statement existed at a time.

The statement is made after an evaluation run and before its results are handed to anyone. It describes that one
run. A new run, or the same results signed again, is a new statement with a new `auditRunId`.

## Envelope

The Statement is carried in a DSSE v1.0.2 envelope, which is a JSON file:

```jsonc
{
  "payloadType": "application/vnd.in-toto+json",
  "payload": "<base64 of the Statement bytes>",
  "signatures": [{"keyid": "<the predicate's keyId>", "sig": "<base64 of a 64-byte Ed25519 signature>"}],

  // Optional, unsigned, regaudit-fhe extension:
  "regauditTimestamps": [{"issuer": "<TSA name>", "tokenB64": "<base64 RFC 3161 token>", "issuedAt": "<RFC 3339>"}]
}
```

Rules, in addition to DSSE:

1. `payloadType` MUST be exactly `application/vnd.in-toto+json`.
2. `signatures` MUST have exactly one entry. One statement has one issuer. Co-signing may come in a later version.
3. `sig` is pure Ed25519 (RFC 8032) over `PAE(payloadType, payload)`, where `payload` is the decoded bytes. It
   decodes to exactly 64 bytes.
4. `keyid` is an unsigned hint. A producer sets it to the predicate's `keyId`. If present it MUST be a string, as
   in DSSE, and an envelope with any other `keyid` is malformed. A verifier MUST NOT accept or refuse a statement
   because of the string's value. regaudit-fhe does not use it: the key is the one the predicate names.
5. Producers SHOULD write standard base64 with padding. Verifiers MUST accept standard and URL-safe base64, as
   DSSE requires. The file's own hash is therefore not a stable identifier; use the sealed digest below.
6. The envelope carries no public key. The verifier takes the key from its trust store.
7. The envelope file is UTF-8 JSON of at most 4 MiB, with no byte order mark and no duplicate keys.
8. `regauditTimestamps` is optional and holds at most 8 entries. Each entry has exactly `issuer` (1 to 256
   characters), `tokenB64` (standard base64 with padding, in canonical form, of an RFC 3161 `TimeStampToken`)
   and `issuedAt` (RFC 3339). These fields are not signed. A token counts only if the verifier's pinned
   timestamp verifier accepts it, following
   [TRUST_SPEC.md section 5.2](../../../TRUST_SPEC.md#52-token-format-and-verification), and its message imprint is
   the sealed digest:

   ```
   sealed_digest = SHA-256( b"regaudit-fhe/ai-run/v2/sealed\x00" || PAE(payloadType, payload) || sig )
   ```

   `sig` is the 64 raw signature bytes. The PAE carries its own lengths and the signature has a fixed length, so
   the concatenation is unambiguous. The digest covers the statement, including the issuer and key identity in the
   predicate, and the signature.
9. Other unknown envelope fields are ignored, as DSSE requires. They are not signed and carry no meaning here.

## Schema

```jsonc
{
  // Standard attestation fields:
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{"name": "<model name>", "digest": {"sha256": "<64 lowercase hex>"}}],

  // Predicate:
  "predicateType": "https://github.com/BAder82t/regaudit-fhe/tree/master/docs/predicates/ai-run/v2",
  "predicate": {
    "statement": "issuer statement; the verifier does not re-run or check it",
    "issuer": "<string>",
    "keyId": "<string>",
    "publicKeyFingerprint": "<64 lowercase hex>",
    "deploymentId": "<string>",
    "auditRunId": "<lowercase hyphenated UUID>",
    "issuedAt": "<RFC 3339, UTC, Z>",
    "audience": ["<verifier id>", ...],                        // optional
    "trustPolicyVersion": <integer>,
    "inputs": [
      {
        "role": "evaluation_dataset" | "inference_input" | "configuration" | "code",
        "resource": {"name": "<string>", "digest": {...}, "uri": "<string>"},   // uri optional
        "version": "<string>"                                    // optional
      }, ...
    ],
    "runtime": {                                                 // optional
      "packages": [{"name": "<string>", "version": "<string>"}, ...],   // optional
      "properties": {"<key>": "<value>", ...}                    // optional
    },
    "claims": [
      {
        "kind": "evaluation_metric",
        "metric": "<string>",
        "value": <number>,
        "unit": "<string>",
        "method": "<string>",
        "dataset": "<name of an evaluation_dataset input>",     // optional
        "sampleSize": <integer>,                                 // optional
        "interval": {"lower": <number>, "upper": <number>, "level": <number>, "method": "<string>"}  // optional
      }, ...
    ]
  }
}
```

### Parsing Rules

These rules differ from the framework's standard parsing rules:

1. **Closed vocabulary.** The Statement, the subject entry, the predicate and every object inside the predicate
   MUST NOT contain fields other than the ones listed in [Fields](#fields). A consumer that follows this
   specification refuses a statement with an unknown field. The framework's default is to ignore unknown fields.
   This predicate refuses them because a field the verifier ignores could change what the issuer meant.
2. **Every change is a major version.** Since unknown fields are refused, no field can be added in a minor
   version. Any change to this predicate gets a new major version and a new Type URI.
3. **Digest sets are closed too.** A digest set contains only the algorithms listed for it below. Others are
   refused rather than ignored.
4. **JSON.** The payload is UTF-8 without a byte order mark. Duplicate keys, `NaN`, `Infinity`, numbers that
   overflow to infinity and nesting deeper than 64 levels are refused. The payload is parsed once, from the bytes
   whose signature was verified.
5. **Numbers.** Every number is finite. An integer, and any number written without a fraction or exponent, MUST be
   within ±(2^53 − 1), so that readers in other languages see the same value.
6. **Strings.** Lengths below are counted in Unicode code points. Strings are compared exactly, with no case
   folding or normalisation.
7. **Lists.** A list MAY be empty only where [Fields](#fields) says so.

### Fields

Statement layer:

| Field | Type | Required | Rule |
|---|---|---|---|
| `_type` | string | yes | Exactly `https://in-toto.io/Statement/v1`. |
| `subject` | list | yes | Exactly one entry: the model the claims are about. |
| `subject[0].name` | string | yes | 1 to 128 characters. A label only. Matching uses the digest. |
| `subject[0].digest` | object | yes | Exactly `{"sha256": "<64 lowercase hex>"}`. |
| `predicateType` | string | yes | Exactly the Type URI above. |
| `predicate` | object | yes | As below. |

Predicate:

| Field | Type | Required | Rule |
|---|---|---|---|
| `statement` | string | yes | Exactly `issuer statement; the verifier does not re-run or check it`. Carried so that anyone reading the raw JSON sees what kind of claim this is. |
| `issuer` | string | yes | 1 to 256 characters. The issuer's name as it appears in the verifier's trust store. |
| `keyId` | string | yes | 1 to 256 characters. The signing key's id in that trust-store entry. |
| `publicKeyFingerprint` | string | yes | SHA-256, lowercase hex, of the signing key's DER `SubjectPublicKeyInfo`. |
| `deploymentId` | string | yes | 1 to 256 characters. The deployment or pipeline that made the statement. The trust store may restrict which deployments a key can sign for. |
| `auditRunId` | string | yes | A UUID in lowercase hyphenated form. New for every statement signed. With `keyId`, it is the identity used for replay detection. |
| `issuedAt` | string | yes | RFC 3339 in UTC with `Z`, with 0 to 6 fractional digits. The time the issuer says it signed. Authenticated time comes only from a timestamp token. |
| `audience` | list of strings | no | 1 to 64 unique entries, each 1 to 256 characters. The verifier ids the statement is meant for. If present, a verifier whose id is not listed refuses it. |
| `trustPolicyVersion` | integer | yes | 0 or more. As in `report.v2`. |
| `inputs` | list | yes | 0 to 64 entries. May be empty. |
| `inputs[].role` | string | yes | One of `evaluation_dataset`, `inference_input`, `configuration`, `code`. |
| `inputs[].resource.name` | string | yes | 1 to 128 characters. Unique across `inputs`. |
| `inputs[].resource.digest` | object | yes | For role `code`: `sha256` (64 lowercase hex), `gitCommit` (40 or 64 lowercase hex), or both. For every other role: exactly `sha256`. |
| `inputs[].resource.uri` | string | no | 1 to 1000 characters. Where the issuer says the input can be found. The verifier does not fetch it. |
| `inputs[].version` | string | no | 1 to 128 characters. The issuer's version label for the input, for example a dataset release. Not checked. |
| `runtime` | object | no | What the evaluation ran on, as stated by the issuer. Not checked. |
| `runtime.packages` | list | no | 1 to 64 entries of `{"name", "version"}`, each 1 to 128 characters, names unique. |
| `runtime.properties` | object | no | 1 to 32 entries. Keys and values are 1 to 128 characters. |
| `claims` | list | yes | 1 to 64 entries. |
| `claims[].kind` | string | yes | `evaluation_metric`. |
| `claims[].metric` | string | yes | 1 to 128 characters. |
| `claims[].value` | number | yes | The reported value. |
| `claims[].unit` | string | yes | 1 to 128 characters. |
| `claims[].method` | string | yes | 1 to 1000 characters. How the value was computed. |
| `claims[].dataset` | string | no | The `resource.name` of an input whose role is `evaluation_dataset`. |
| `claims[].sampleSize` | integer | no | 1 to 2^53 − 1. The number of examples the value was computed on. |
| `claims[].interval` | object | no | `lower` and `upper` are numbers with `lower` ≤ `upper`. `level` is a number strictly between 0 and 1. `method` is 1 to 1000 characters. The verifier checks only these rules, not whether the interval is right. |

Two claims for the same `metric` are allowed only if their `dataset` differs. A missing `dataset` counts as one value of its own.

## Verification

This is how regaudit-fhe will verify the predicate. Other consumers may check less, but then their result is not
regaudit-fhe's `TRUSTED`.

1. Read the envelope under the rules in [Envelope](#envelope), and parse the statement from the decoded payload
   bytes under [Parsing Rules](#parsing-rules) and [Fields](#fields). Any failure is `MALFORMED_ENVELOPE`
   (`verify_trusted` reports it as `MALFORMED_REPORT`). The statement is read once, from the same bytes whose
   signature step 2 checks.
2. Look up the predicate's `keyId` in the trust store. With no entry for it the result is `ISSUER_UNKNOWN`.
   Otherwise verify the signature over the PAE bytes with that entry's key; if it does not verify the result is
   `SIGNATURE_INVALID`. The DSSE `keyid` is not used. A retired or compromised key is still looked up here; step
   4 decides whether its signature is acceptable.
3. Bind the identity: `publicKeyFingerprint` must be the entry key's fingerprint (`FINGERPRINT_MISMATCH`),
   `issuer` must be the entry's issuer (`ISSUER_MISMATCH`), `deploymentId` must be allowed by the entry
   (`DEPLOYMENT_NOT_ALLOWED`), and the entry must name the primitive `ai_run` (`PRIMITIVE_NOT_ALLOWED`). An entry
   with a parameter-set pin cannot be met by this predicate (`PIN_MISMATCH`).
4. Apply the same steps as for every `report.v2`, in the same order: key lifecycle, timestamp policy (over the
   sealed digest above), audience, maximum age and future dates (from `issuedAt`), and replay last. The replay
   identity is (`keyId`, `auditRunId`), the same identity as a `report.v2`'s (`key_id`, `audit_run_id`), so a v1
   report and a v2 statement with the same key and run id are one report. The reason codes are the existing ones.

With no trust material there is nothing to verify against, since the envelope carries no key. There is no
self-signed development mode for this predicate.

A generic DSSE or in-toto tool, for example `cosign verify-blob-attestation --key`, checks the signature, the
subject digest and the predicate type. It does not do step 3 or step 4: it does not know the trust store, key
lifecycle, timestamps, audience, age or replay. A tool that says "verified" has checked much less than
regaudit-fhe's `TRUSTED`.

On the command line, `regaudit-fhe verify --trusted-keys STORE` and `regaudit-fhe evaluate` read this format as well
as v1, with the same exit codes. `verify` without a trust store refuses it, with or without `--allow-self-signed`.
The experimental revocation options do not support it and refuse it. No command produces it: use
`regaudit_fhe.ai_run_v2.ai_run_statement_v2`. The HTTP server's `/v1/verify` does not read it and answers 422.

With replay recording on, `evaluate` and `evaluate_evidence` record a statement only when the buyer's policy accepts
it. A statement the policy rejects can be presented again.

## Example

The values are illustrative. The digests are SHA-256 of short placeholder strings, not of real files.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "income-classifier.onnx",
      "digest": {"sha256": "838d0b617b95eb9b09ab270b111eee08bab1f472dc4a13a0edf16497a7cb232a"}
    }
  ],
  "predicateType": "https://github.com/BAder82t/regaudit-fhe/tree/master/docs/predicates/ai-run/v2",
  "predicate": {
    "statement": "issuer statement; the verifier does not re-run or check it",
    "issuer": "example-evaluator",
    "keyId": "example-evaluator-2026-01",
    "publicKeyFingerprint": "b4b987cd03f6509b1b31c2591ac24291294759962c459550f286294d691fecb9",
    "deploymentId": "evaluation-pipeline",
    "auditRunId": "6f1c2a7e-3b4d-4e8f-9a0b-1c2d3e4f5a6b",
    "issuedAt": "2026-12-12T10:00:00Z",
    "audience": ["example-buyer"],
    "trustPolicyVersion": 1,
    "inputs": [
      {
        "role": "evaluation_dataset",
        "resource": {
          "name": "adult-test",
          "digest": {"sha256": "f2b3a224fe2402ef697b6190747e6a23c995d43280a37cba289ae36a294fe64d"},
          "uri": "https://archive.ics.uci.edu/dataset/2/adult"
        },
        "version": "UCI Adult, test split"
      },
      {
        "role": "configuration",
        "resource": {
          "name": "eval-config.json",
          "digest": {"sha256": "f21d3f109039416f8a43c8db942e26c1f1228addc2bac0f93439a8c951b5163a"}
        }
      },
      {
        "role": "code",
        "resource": {
          "name": "evaluate.py",
          "digest": {"gitCommit": "247434cc738545775e6bd0921de3ff2b057b5cb6"}
        }
      }
    ],
    "runtime": {
      "packages": [{"name": "scikit-learn", "version": "1.7.2"}],
      "properties": {"python": "3.12.8", "platform": "linux-x86_64"}
    },
    "claims": [
      {
        "kind": "evaluation_metric",
        "metric": "accuracy",
        "value": 0.8512,
        "unit": "fraction",
        "method": "share of correct predictions at threshold 0.5",
        "dataset": "adult-test",
        "sampleSize": 16281,
        "interval": {"lower": 0.8457, "upper": 0.8566, "level": 0.95, "method": "Wilson score interval"}
      },
      {
        "kind": "evaluation_metric",
        "metric": "statistical_parity_difference",
        "value": 0.0712,
        "unit": "absolute difference",
        "method": "difference in positive-prediction rate between the two values of the sex attribute",
        "dataset": "adult-test",
        "sampleSize": 16281
      }
    ]
  }
}
```

## Changelog and Migrations

### v2 (this draft)

First version as an in-toto predicate. Compared with `ai_run` v1 (a `regaudit-fhe.report.v2` envelope with
`primitive` `ai_run` and result version `regaudit-fhe.ai-run.v1`):

| v1 | v2 |
|---|---|
| `result.subject` and `model_commitment` | `subject[0]` |
| `result.inputs[]` with `role`, `name`, `sha256` | `predicate.inputs[]` with `role` and a `resource`; new role `code`; optional `uri` and `version` |
| `result.environment` (flat string map) | `predicate.runtime` with `packages` and `properties` |
| `result.claims[]` | `predicate.claims[]`, with optional `sampleSize` and `interval` |
| `issuer`, `key_id`, `public_key_fingerprint`, `deployment_id`, `audit_run_id`, `audience`, `issued_at`, `trust_policy_version` in the signed body | The same in `predicate`, in lowerCamelCase. `issuedAt` must be UTC with `Z` |
| `backend`, `parameter_set`, `parameter_set_hash`, `depth_budget`, `algorithm_version`, `input_commitments`, `regulations`, `dp` | Removed. They describe FHE audit reports and meant nothing for an evaluation statement |
| Ed25519 over `regaudit-fhe/report/v2/sign\0` and canonical JSON | Ed25519 over the DSSE PAE of the exact payload bytes. No canonical JSON |
| `receipt` with the embedded public key | No key in the envelope. The trust store supplies it |
| `timestamps[]` over the v2 sealed digest | `regauditTimestamps[]` over the sealed digest defined above |

v1 statements stay verifiable. A verifier can accept both. A v1 statement cannot be turned into v2 without the
issuer signing again, and the signed v2 statement is a new statement with its own `auditRunId`.

### Open before this leaves draft

The Type URI is decided: it is the GitHub URL of this page, the same form npm uses for its publish predicate. It
cannot change once a release implements the predicate.

Test vectors are in [tests/vectors/ai_run_v2/](../../../../tests/vectors/ai_run_v2/vectors.json), signed with the
RFC 8032 TEST 1 key: valid statements, refusals by the verifier and refusals by the parser, each with its expected
outcome.

Still open:

- A Sigstore bundle as an optional container, without keyless signing or a transparency log.
