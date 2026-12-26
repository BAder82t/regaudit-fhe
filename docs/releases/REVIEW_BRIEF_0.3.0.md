# Review brief: regaudit-fhe 0.3.0, release candidate 4

This brief is for an outside reviewer of one frozen source revision. **No independent review of this code has
happened yet.** The maintainer's own tests and automated gates are not an audit, a certification or an independent
review. Nothing from this revision is released: no tag, no PyPI upload, no GitHub release.

## 1. What to review

| Item | Value |
|---|---|
| Repository | https://github.com/BAder82t/regaudit-fhe (public) |
| Branch | `release/0.3.0-rc4` |
| Commit | `62e55e893426d55af21962a508e757014637f3c6` |
| Tree | `5eb23ceff179150238b36a66908a159a8985f6d2` |
| Based on | `master` at `4f332d5a89415b93fda629add99f464f0b26d89c`, plus the version change and pull request #157 |
| Version | `0.3.0`, the version it would ship with |
| Last published release | 0.2.1 |
| Licence | AGPL-3.0-or-later |

All code links below point at that commit. This brief was written after the freeze, so it is not part of the commit.

It replaces candidate 3 (`e612508`). The only code changes since then are in what a producer signs by default: a report names
no regulation unless the caller does, and a report on plain data signs `security_bits: 0` instead of 128 (C18). To see them:
`git diff e612508 62e55e8`. `master` has newer work, such as `ai_run` v2, that is not in this candidate.

The library signs evidence (Ed25519 over canonical JSON, `report.v2`) and verifies it against a trust store and a
policy held by the verifier. The central claim is narrow: **under a strict profile, a verifier accepts a report only if
it was signed by a key the verifier enrolled, for that issuer and that kind of evidence, and its signed contents were
not changed.** A signature shows who made a claim, not that the claim is true or that any computation ran. A report
does not prove compliance or encryption.

"Strict profile" means `confidential`, `high-assurance` or `secure-v1`. **The default everywhere is `development`**
(library `VerificationPolicy()`, `verify_trusted`, `verify`, `evaluate`), which is weaker. See section 5.

## 2. Build and test

You need git, Python 3.10 or later (the maintainer's run used CPython 3.12) and network access to PyPI. Use Linux or
macOS, a non-root account and `umask 022`; other settings have not been checked.

```sh
git clone --branch release/0.3.0-rc4 https://github.com/BAder82t/regaudit-fhe.git
cd regaudit-fhe
git rev-parse HEAD 'HEAD^{tree}'      # must print the commit and tree in section 1
umask 022
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,server]"
```

Do not install `requirements-dev.txt`: its pins conflict (`httptools==0.7.1` against `uvicorn[standard]==0.54.0`).

Run every test this brief cites (they are in these files):

```sh
python -m pytest tests/test_ai_run.py \
  tests/test_ai_run_verification_cases.py \
  tests/test_canonical_v2.py \
  tests/test_cli_signing_key_passphrase.py \
  tests/test_cli_trust_scope.py \
  tests/test_envelope_object_exact_types.py \
  tests/test_evidence_policy.py \
  tests/test_f09_issuer_substitution.py \
  tests/test_migration_operator_declared.py \
  tests/test_plain_report_claims.py \
  tests/test_replay_expiry_edge.py \
  tests/test_replay_local.py \
  tests/test_replay_migration.py \
  tests/test_replay_policy_floor.py \
  tests/test_replay_shared_and_omitted.py \
  tests/test_replay_storage_policy.py \
  tests/test_report_v2.py \
  tests/test_server_availability.py \
  tests/test_storage_policy_paths.py \
  tests/test_trust_add_storage.py \
  tests/test_trust_entries.py \
  tests/test_trust_store_durability.py \
  tests/test_trust_store_storage_policy.py \
  tests/test_verification_engine.py \
  tests/test_verify_trusted.py
```

On macOS this gave 1,202 passed, 2 skipped. Allow about eight minutes. pytest may warn that it could not remove old
temporary directories; that does not affect the result. On Linux (Python 3.13, non-root) it gave 1,169 passed, 35 skipped,
0 failed. The macOS ACL tests skip there.

Full suite, which also needs the TenSEAL extra (it has wheels for some platforms and
interpreters only):

```sh
pip install -e ".[dev,server,fhe]"
REGAUDIT_REQUIRE_TENSEAL=1 python -m pytest tests/ -q --gate --gate-dir test-gate \
  --cov=regaudit_fhe --cov-fail-under=80
```

The expected last word is `TEST GATE: PASS`; the ledger is `test-gate/test-gate-ledger.txt` and
[docs/TEST_GATES.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/TEST_GATES.md) explains it. Build and check the distributions:

```sh
pip install "build==1.6.1" "twine==7.0.0"
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" python -m build --outdir dist .
twine check dist/* && python scripts/check_release_metadata.py --dist dist --tag v0.3.0
```

The maintainer's run of this commit on 2026-12-26 (macOS arm64, CPython 3.12.11, TenSEAL 0.3.18) passed lint, `mypy`,
`bandit`, the full suite (3,479 required tests: 3,474 passed, 5 declared skips; 1,255 optional passed; 89.05%
coverage), the sdist tests and `pip-audit`, and built the wheel
`1d9e19b39f912b05d52bddf026b87af3ba4c6d4aaef3b1c75bbde44f8e05d785`. A release rehearsal on Linux (Python 3.10 to 3.13)
passed and built a wheel with the same hash.

That wheel hash was reproduced with standard zlib 1.3.1 and setuptools 84.2.1. With zlib-ng, which some Linux distributions
use, the hash is `a3eab67bea1e11c43cd59801f6263c9129e3cdc13b36c397c93d37f07d990812`, but the files inside are identical.
If your hash differs, compare the unpacked files.

Not run on this commit: the full suite on Linux, OpenFHE, Windows. Please
treat these as the maintainer's statements until you reproduce them.

## 3. Where to look

In order of importance:

| File | What it decides |
|---|---|
| [verification.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py) | the verdict: identity, key lifecycle, freshness, audience, replay |
| [report_v2.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py) | signed fields, strict parsing, what a timestamp binds |
| [canonical.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/canonical.py) | the signed bytes and the strict JSON parser |
| [trust.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/trust.py) | trust store parsing, issuer names, loading from disk |
| [replay.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/replay.py) | replay records, stored floors, migration |
| [ai_run.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/ai_run.py) | the AI evaluation statement format |
| [evidence_policy.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/evidence_policy.py) | a buyer's rules on top of verification |
| [_storage_policy.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_storage_policy.py) | whether another local account could change a file |

Secondary: [_trust_lifecycle.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_trust_lifecycle.py), `_store_write.py`, `_key_file.py`,
`cli.py` and [server.py](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/server.py). Design documents:
[TRUST_SPEC.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/TRUST_SPEC.md), [THREAT_MODEL.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/THREAT_MODEL.md),
[REPORT_FORMAT.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/REPORT_FORMAT.md), [MIGRATION_0.3.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/MIGRATION_0.3.md).

## 4. Claims to test

Please try to break each one. The cited tests show the intended behaviour on the cases they cover, not that the claim
holds in general.

### Verification

**C1. The signature is checked with the enrolled key, never the key inside the report.** An unknown `key_id` is
refused. Without a trust store a report is never accepted.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L528-L827).
Tests: [`test_verification_engine.py::test_signature_by_another_key_is_invalid`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L126-L139),
[`test_verification_engine.py::test_unknown_issuer_key_id`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L181-L185),
[`test_verification_engine.py::test_embedded_pem_and_signed_fingerprint_must_match_the_registered_key`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L196-L203),
[`test_verification_engine.py::test_self_signed_without_trust_material_is_never_accepted`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L142-L151).

**C2. Changing a signed field is detected.** The signature is domain-separated. Timestamps and the embedded public key
are outside it; the latter must equal the enrolled key.
Code: [`report_v2.py` `AuditEnvelopeV2.signing_input`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py#L226-L228), [`report_v2.py` `AuditEnvelopeV2.sealed_digest`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py#L230-L242).
Tests: [`test_report_v2.py::test_every_identity_field_is_covered_by_the_signature`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_report_v2.py#L109-L136),
[`test_report_v2.py::test_signature_is_not_valid_over_the_bare_canonical_body`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_report_v2.py#L101-L106),
[`test_ai_run.py::test_changed_value_after_signing_is_not_trusted`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run.py#L98-L103).

**C3. Ambiguous input is refused** on the strict parsing path (`verify_trusted`, `verify`, `/v1/verify`): duplicate keys,
non-finite numbers, byte order mark, trailing data, unknown `report.v2` fields, a digest with a trailing newline, more
than 4 MiB or 64 levels. `parse_envelope` stays lenient for `report.v1`.
Code: [`canonical.py` `loads_strict`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/canonical.py#L128-L162), [`report_v2.py` `parse_envelope_strict`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py#L717-L754), [`report_v2.py` `AuditEnvelopeV2.from_dict`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py#L296-L440).
Tests: [`test_canonical_v2.py::test_loads_strict_refuses_duplicate_keys`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_canonical_v2.py#L88-L91),
[`test_canonical_v2.py::test_loads_strict_refuses_excessive_depth`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_canonical_v2.py#L145-L148),
[`test_canonical_v2.py::test_loads_strict_refuses_oversized_input`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_canonical_v2.py#L140-L142),
[`test_verify_trusted.py::test_duplicate_keys_nan_and_trailing_data_in_text_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verify_trusted.py#L189-L197),
[`test_report_v2.py::test_unknown_fields_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_report_v2.py#L182-L198),
[`test_report_v2.py::test_a_signed_value_with_a_trailing_newline_is_never_trusted`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_report_v2.py#L645-L658).

**C4. Under a strict profile an enrolled key cannot sign under another issuer's name.** The store must name the issuer
of every key, and an issuer only stated through `trust migrate` is refused. An envelope object built by a caller with
substituted types is refused.
Code: [`verification.py` `VerificationPolicy.__post_init__`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L157-L239), [`verification.py` `_is_untrusted_object`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L508-L525).
Tests: [`test_f09_issuer_substitution.py::test_substituted_issuer_in_a_v2_report`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_f09_issuer_substitution.py#L137-L139),
[`test_f09_issuer_substitution.py::test_the_real_cli`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_f09_issuer_substitution.py#L284-L295),
[`test_envelope_object_exact_types.py::test_the_finding_a_substituted_issuer_through_a_str_subclass_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_envelope_object_exact_types.py#L145-L154),
[`test_migration_operator_declared.py::test_every_strict_profile_refuses_it_and_says_why`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_migration_operator_declared.py#L301-L306).

**C5. A key is limited to its scope** (deployments, primitives, parameter-set pin), and `ai_run` must be named
explicitly: an entry with no `primitives` list does not cover it.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L528-L827), [`trust.py` `_parse_entry`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/trust.py#L451-L501).
Tests: [`test_verification_engine.py::test_registered_scope_is_enforced`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L232-L250),
[`test_ai_run.py::test_an_unscoped_entry_cannot_issue_ai_run`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run.py#L112-L118),
[`test_ai_run.py::test_an_entry_scoped_to_other_primitives_cannot_issue_ai_run`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run.py#L106-L109).

**C6. A retired or compromised key is refused unless authenticated time and a fresh trust history say otherwise.** An
unknown compromise time refuses everything. The library ships no timestamp verifier and produces no authenticated
history: a caller that supplies either is trusted. `development` can opt into signer-asserted time for retired keys.
Code: [`verification.py` `_apply_key_lifecycle`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L830-L898), [`verification.py` `_evaluate_timestamps`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L462-L500).
Tests: [`test_verification_engine.py::test_retired_key_without_chronology_is_refused_by_default`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L325-L330),
[`test_verification_engine.py::test_retired_key_signed_after_retirement_is_refused_even_with_a_valid_token`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L371-L376),
[`test_verification_engine.py::test_compromised_key_ignores_signer_asserted_time_even_in_development`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L467-L474),
[`test_verification_engine.py::test_compromised_unknown_boundary_rejects_all_even_with_chronology`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L477-L485).

**C7. Audience and age are enforced** when configured. Strict profiles require a maximum age. `issued_at` is the
signer's statement.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L528-L827).
Tests: [`test_verification_engine.py::test_audience_is_enforced_when_both_sides_name_one`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L588-L594),
[`test_ai_run_verification_cases.py::test_outside_development_a_named_audience_needs_a_verifier_id`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run_verification_cases.py#L159-L166),
[`test_verification_engine.py::test_max_age_and_future_dated_reports`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L597-L606).

**C8. One public key cannot be enrolled under two key ids**, so a compromised key cannot be relabelled.
Code: [`trust.py` `_require_unique_keys`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/trust.py#L406-L416), [`trust.py` `TrustStore.__post_init__`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/trust.py#L528-L587).
Test: [`test_trust_entries.py::test_same_key_under_two_key_ids_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_entries.py#L182-L191).

### AI evaluation evidence

**C9. The `ai_run` statement has a closed vocabulary** with bounded sizes and finite numbers, no regulation mapping and
no differential-privacy block. It records what the issuer states; nothing re-runs the evaluation.
Code: [`ai_run.py` `validate_result`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/ai_run.py#L102-L184), [`report_v2.py` `_check_statement`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/report_v2.py#L443-L461).
Tests: [`test_ai_run.py::test_malformed_results_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run.py#L138-L172), [`test_ai_run.py::test_ai_run_cannot_carry_dp_or_regulations_claims`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run.py#L189-L193).

**C10. A buyer's policy can only narrow what verification accepted.** `evaluate_evidence` verifies the report itself, a
policy cannot enrol an issuer, and a policy that does not parse is refused. A rule that omits `unit` or
`dataset_sha256` matches any; a policy that omits issuers, keys or subject does not restrict them.
Code: [`evidence_policy.py` `evaluate_evidence`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/evidence_policy.py#L212-L286), [`evidence_policy.py` `parse_policy`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/evidence_policy.py#L122-L178), [`evidence_policy.py` `_rule_code`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/evidence_policy.py#L193-L209).
Tests: [`test_evidence_policy.py::test_a_policy_cannot_enrol_an_issuer`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_evidence_policy.py#L250-L254),
[`test_evidence_policy.py::test_bad_policies_are_refused_never_defaulted`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_evidence_policy.py#L260-L344).

**C11. With replay recording on, a rejected report is not used up, and an accepted one is accepted once** by verifiers
sharing one replay file.
Code: [`evidence_policy.py` `evaluate_evidence`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/evidence_policy.py#L212-L286).
Tests: [`test_ai_run_verification_cases.py::test_with_recording_a_report_the_buyer_rejects_is_not_recorded`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run_verification_cases.py#L500-L513),
[`test_ai_run_verification_cases.py::test_a_report_recorded_by_another_verifier_during_the_evaluation_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_ai_run_verification_cases.py#L539-L545).

### Replay and files on disk

**C12. Recording is atomic, live entries are never evicted, and a forged report cannot use up a genuine run id.** Outside
`development`, a store failure refuses the report.
Code: [`replay.py` `SqliteReplayCache.record`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/replay.py#L908-L949), [`verification.py` `_apply_replay`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L901-L935).
Tests: [`test_replay_local.py::test_concurrent_records_of_one_id_admit_exactly_one`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_local.py#L75-L91),
[`test_replay_local.py::test_capacity_exhaustion_fails_closed_and_never_evicts_live_entries`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_local.py#L62-L72),
[`test_verification_engine.py::test_a_forgery_cannot_burn_a_genuine_audit_run_id`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L634-L642),
[`test_verification_engine.py::test_confidential_replay_failure_is_fail_closed`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_verification_engine.py#L747-L760).

**C13. Raising `max_age` against an existing replay file does not make an old report acceptable again.** This needs the
shipped SQLite cache; a caller's own cache without `bind_max_age` has no such floor.
Code: [`verification.py` `_bound_max_age`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/verification.py#L347-L371), [`replay.py` `SqliteReplayCache._bind_floor`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/replay.py#L760-L791).
Tests: [`test_replay_policy_floor.py::test_the_finding_raising_max_age_no_longer_accepts_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_policy_floor.py#L70-L77),
[`test_replay_shared_and_omitted.py::test_two_services_on_one_file_do_not_accept_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_shared_and_omitted.py#L61-L70),
[`test_replay_shared_and_omitted.py::test_a_later_run_that_omits_max_age_does_not_get_thirty_days`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_shared_and_omitted.py#L104-L109),
[`test_replay_policy_floor.py::test_a_third_party_cache_without_the_method_still_works_and_has_no_floor`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_policy_floor.py#L214-L218).

**C14. A strict profile refuses a trust store or replay file that another unprivileged account could change**, directly,
through a directory or link, or (on macOS) an ACL.
Code: [`_storage_policy.py` `resolve_file`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_storage_policy.py#L186-L212), [`_storage_policy.py` `resolve_directory`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_storage_policy.py#L126-L179), [`_storage_policy.py` `file_problem`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_storage_policy.py#L215-L226),
[`trust.py` `_read_store_file`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/trust.py#L325-L358), [`replay.py` `SqliteReplayCache._storage_state`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/replay.py#L697-L719).
Tests: [`test_trust_store_storage_policy.py::test_a_store_others_can_write_gives_no_verdict_even_after_it_is_changed`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_store_storage_policy.py#L122-L137),
[`test_replay_storage_policy.py::test_a_file_others_can_write_is_refused_and_left_alone`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L166-L173),
[`test_replay_storage_policy.py::test_an_acl_letting_others_change_the_file_is_refused_and_not_called_durable`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L303-L310),
[`test_storage_policy_paths.py::test_the_directory_holding_a_middle_link_is_checked_for_a_store`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_storage_policy_paths.py#L112-L117).

**C15. Store edits do not lose or launder entries.** `trust add` refuses a directory others can write, a write is old or
new and never torn, and `trust scope` needs the enrolled key's fingerprint.
Code: [`cli.py` `_trust_add_locked`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/cli.py#L594-L653), [`_trust_lifecycle.py` `scope`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_trust_lifecycle.py#L384-L426), [`_trust_lifecycle.py` `_write_atomic`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_trust_lifecycle.py#L199-L237).
Tests: [`test_storage_policy_paths.py::test_trust_add_does_not_keep_a_key_planted_while_it_runs`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_storage_policy_paths.py#L208-L217),
[`test_trust_store_durability.py::test_sigkill_during_write_leaves_old_or_new_never_torn`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_store_durability.py#L292-L320),
[`test_trust_add_storage.py::test_two_adds_that_overlap_both_land`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_add_storage.py#L156-L183),
[`test_cli_trust_scope.py::test_a_wrong_fingerprint_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_cli_trust_scope.py#L291-L298).

### Secondary

**C16. An encrypted signing key uses PBES2 with PBKDF2-HMAC-SHA256 (600,000 iterations) and AES-256-CBC.** The module
writes the ASN.1 wrapper itself because `cryptography` fixes a lower iteration count.
Code: [`_key_file.py` `encrypted_pkcs8_pem`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/_key_file.py#L75-L111).
Tests: [`test_cli_signing_key_passphrase.py::test_the_encryption_is_pbes2_pbkdf2_sha256_600000_aes256cbc`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_cli_signing_key_passphrase.py#L152-L161),
[`test_cli_signing_key_passphrase.py::test_a_wrong_passphrase_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_cli_signing_key_passphrase.py#L305-L310).

**C17. `/v1/audit` authenticates before reading the body by default, and slow bodies are cut off.**
Code: [`server.py` `build_app`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/server.py#L1303-L1664), [`server.py` `_read_body`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/server.py#L1101-L1184).
Tests: [`test_server_availability.py::test_auth_before_body_refuses_without_reading_or_parsing`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_server_availability.py#L618-L639),
[`test_server_availability.py::test_a_body_slower_than_the_minimum_rate_is_answered_408_and_frees_the_budget`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_server_availability.py#L279-L297).

### What a report states

**C18. A new report on plain data states no security level, and no report names a regulation the caller did not give.**
Signing a level above 0 for the `plaintext` backend, or 0 for any other backend, raises `ValueError`. The schemas allow 0 for
`plaintext` only. They still accept 128 there, because reports from 0.2.1 and earlier carry it. `security_bits` is what the
producer states; the verifier does not check it.
Code: [`reports.py` `parameter_set_to_sign`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/src/regaudit_fhe/reports.py#L226-L239), [envelope.v2.schema.json](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/schemas/envelope.v2.schema.json).
Tests: [`test_plain_report_claims.py::test_a_plain_report_signs_zero_and_is_trusted_and_valid`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_plain_report_claims.py#L50-L56),
[`test_plain_report_claims.py::test_the_command_line_signs_zero_and_no_label`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_plain_report_claims.py#L79-L84),
[`test_plain_report_claims.py::test_a_plain_report_cannot_be_signed_with_a_security_level`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_plain_report_claims.py#L89-L91),
[`test_plain_report_claims.py::test_an_encrypted_backend_cannot_be_signed_with_the_plaintext_zero`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_plain_report_claims.py#L106-L113),
[`test_plain_report_claims.py::test_the_schema_allows_zero_for_plaintext_only`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_plain_report_claims.py#L117-L134).

## 5. Out of scope, known limits, open decisions

**Out of scope:** the encrypted (FHE) backends, `dp.py`, the experimental `revocation` commands, the portal application
(`portal/`, pinned to 0.2.1), and an experimental separated-execution protocol on another branch. Findings there are
welcome but are not part of the claim.

**Known limits.** Tell us if one is wrongly scoped.

- `development` accepts a substituted issuer name with a trust store that states no issuers (bare or `keys` form):
  [`test_f09_issuer_substitution.py::test_verify_trusted_with_its_default_policy`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_f09_issuer_substitution.py#L202-L210). It notes `ISSUER_UNBOUND`.
- `development` does not require a maximum age, replay checking or an audience, only warns about an unsafe trust store,
  and accepts a report when the replay store fails.
- Enrolment is what the operator types. There is no root of trust, signed trust bundle or authenticated distribution.
- Time is the signer's statement unless you pin a timestamp verifier. None is bundled.
- Replay protection is local to one file. A second verifier with separate state accepts the same report. A deleted or
  restored file forgets.
- Storage checks keep out other local accounts only, not the same account, an administrator or a restored backup.
  Linux ACLs are inferred from group mode bits.
- Strict guarantees assume no hostile code in the verifier's own process.
- The HTTP server's own audit reports are signed with a fresh key and can only be `SELF_SIGNED_ONLY`. They are
  `report.v1`, from plaintext functions.
- `ai_run` is attribution only: free-text units and methods, no sample size, confidence interval, evaluation-code
  digest or execution attestation.
- Canonical number formatting is Python's; a verifier in another language would need RFC 8785 or an equivalent.
- An encrypted key file is only as safe as its passphrase. Encryption is optional.

**Open decisions.** O8 in [TRUST_SPEC.md section 13](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/TRUST_SPEC.md), trust-anchor custody, is on **hold**:
who holds the anchor, who approves, rotation quorum, recovery and first distribution are not designated. So
anchor-signed bundles, durable monotonic history, `high-assurance` historical acceptance and a shared replay store are
not implemented (sections 4.5, 11.1 and C.1). No timestamp authority has been selected (O9).

## 6. The four 0.2.1 advisories

0.2.1 stays affected. No patch release for 0.2.x is planned, and the changes below are unreleased.

| Advisory | Change in the candidate | Test | Left open |
|---|---|---|---|
| [Issuer attribution](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/advisories/issuer-attribution-0.2.1.md) | Strict profiles refuse a store without issuers or with migrated-only issuers, and refuse caller-built objects with substituted types (C4) | [`test_f09_issuer_substitution.py::test_substituted_issuer_in_a_v2_report`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_f09_issuer_substitution.py#L137-L139), [`test_envelope_object_exact_types.py::test_the_finding_a_substituted_issuer_through_a_str_subclass_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_envelope_object_exact_types.py#L145-L154) | **Not fixed under `development`, the default:** bare and `keys` stores still give `TRUSTED` for the wrong issuer, and so does the substituted-type object ([`test_envelope_object_exact_types.py::test_limit_development_is_not_covered`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_envelope_object_exact_types.py#L274-L278)). The mitigation (an `entries` store) still applies. |
| [Replay limitations](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/advisories/replay-limitations-0.2.1.md) | A stored floor stops a raised or omitted `max_age` (C13); an identifier now lives through its expiry instant, closing the `clock_skew=0` case; old replay files must be migrated | [`test_replay_policy_floor.py::test_the_finding_raising_max_age_no_longer_accepts_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_policy_floor.py#L70-L77), [`test_replay_expiry_edge.py::test_a_report_is_not_accepted_twice_at_exactly_issued_at_plus_max_age`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_expiry_edge.py#L44-L56), [`test_replay_migration.py::test_a_published_file_is_refused_until_migrated`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_migration.py#L100-L109) | Separate, lost or restored stores; the verifier's clock; a caller's own cache without a floor; `development` accepts when replay state is unavailable. |
| [Replay file permissions](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/advisories/replay-file-permissions-0.2.1.md) | Strict profiles refuse an unsafe file or path; new files are `0600` (C14) | [`test_replay_storage_policy.py::test_a_file_others_can_write_is_refused_and_left_alone`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L166-L173), [`test_replay_storage_policy.py::test_a_new_file_is_0600_whatever_the_umask`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L152-L160) | `development` still uses the file and reports `replay_durable: false` ([`test_replay_storage_policy.py::test_development_keeps_working_but_does_not_call_an_unsafe_file_durable`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L422-L427)). The advisory says it will warn; `verify` prints no warning about the replay file. Records are unauthenticated ([`test_replay_storage_policy.py::test_limit_the_same_account_can_still_erase_the_records_and_nothing_notices`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_replay_storage_policy.py#L551-L560)). |
| [Trust store permissions](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/docs/advisories/trust-store-permissions-0.2.1.md) | Strict profiles refuse an unsafe store or path; `trust add` creates `0600`, keeps an existing mode and refuses an unsafe store (C14, C15) | [`test_trust_store_storage_policy.py::test_a_store_others_can_write_gives_no_verdict_even_after_it_is_changed`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_store_storage_policy.py#L122-L137), [`test_trust_add_storage.py::test_new_store_is_created_owner_only_whatever_the_umask`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_add_storage.py#L85-L93) | `development` loads the store, warns and can report `TRUSTED` for an added key ([`test_trust_store_storage_policy.py::test_development_still_loads_it_warns_and_is_not_protected`](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/tests/test_trust_store_storage_policy.py#L297-L302)). A change made before the mode was corrected is not detected. A store built in memory is not checked. |

The advisory texts describe the storage checks as being on the pull request #65 branch. They are now in `master` and in
this candidate, and still in no release.

## 7. Reporting findings

Email **b@vaultbytes.com**, subject `regaudit-fhe security`, as [SECURITY.md](https://github.com/BAder82t/regaudit-fhe/blob/62e55e893426d55af21962a508e757014637f3c6/SECURITY.md) describes. Please do
not open a public issue for a vulnerability. For each finding give the claim number, the profile, a reproduction and
the impact. Please also say what you did not look at.
