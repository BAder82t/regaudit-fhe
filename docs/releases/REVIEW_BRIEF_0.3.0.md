# Review brief: regaudit-fhe 0.3.0, release candidate 6

This brief is for an outside reviewer of one frozen source revision. **No independent review of this code has
happened yet.** The maintainer's own tests and automated gates are not an audit, a certification or an independent
review. Nothing from this revision is released: no tag, no PyPI upload, no GitHub release.

## 1. What to review

| Item | Value |
|---|---|
| Repository | https://github.com/BAder82t/regaudit-fhe (public) |
| Branch | `release/0.3.0-rc6` |
| Commit | `d001551edadb98d5bfecbc5c2c10f8926e1a0e60` |
| Tree | `869cca02b541e739a2b422e4c8e5d34303001187` |
| Based on | `master` at `29a1b57bce87eed1f3e62906cffa7fd3d01c0828`, plus two small commits |
| Version | `0.3.0`, the version it would ship with |
| Last published release | 0.2.3 |
| Licence | AGPL-3.0-or-later |

All code links below point at that commit. This brief was written after the freeze, so it is not part of the commit.

**It replaces candidate 5** (`e0c26e2`). An AI-assisted review by the maintainer found the problems below. It was not an audit or an
independent review. Version 0.2.3 fixes those that affect published versions, except for some smaller ones that its
[advisory](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/advisories/wrong-results-and-limits-0.2.2.md) lists as still open.

| Fixed since candidate 5 | Claim | Test |
|---|---|---|
| **The concordance audit reported a wrong C-index**, 0.66 instead of 1 for a perfect ranking. All published versions up to 0.2.2 | none | [`test_concordance_semantics.py::test_the_command_line_and_server_path_reports_the_exact_index`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_concordance_semantics.py#L139-L160) |
| **The fairness audit took a missing rate as 0.** It now refuses such data. All published versions up to 0.2.2 | none | [`test_fairness_undefined.py::test_an_undefined_rate_is_refused_with_a_typed_error_naming_only_the_rates`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_fairness_undefined.py#L93-L103) |
| **A policy rule ignored a claim in another unit**, so a report that contradicts itself could pass a buyer's policy | C10 | [`test_input_refusals.py::test_a_claim_in_another_unit_on_the_same_data_is_not_ignored`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L127-L135) |
| A policy built by hand in Python was not checked: issuer names given as text matched on any part | C10 | [`test_evidence_policy.py::test_a_policy_built_by_hand_is_refused_when_it_breaks_a_rule`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_evidence_policy.py#L416-L443) |
| `verify` matched part of an audience name if a Python object held text instead of a list | C7 | [`test_input_refusals.py::test_an_audience_names_a_verifier_only_in_full`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L545-L559) |
| The time `24:00:00` gave another verdict on Python 3.14, and offsets such as `+00:99` were read | C3 | [`test_input_refusals.py::test_hour_24_is_refused_on_every_python_version`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L154-L159), [`test_input_refusals.py::test_an_impossible_utc_offset_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L162-L170) |
| Incomplete or costly Python objects raised an error or took seconds, and error texts could be very long | C3 | [`test_input_refusals.py::test_every_field_of_the_wrong_type_is_refused_by_verify`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L468-L485), [`test_input_refusals.py::test_shared_lists_are_refused_without_walking_every_path`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L289-L297), [`test_input_refusals.py::test_untrusted_text_cannot_make_a_refusal_huge`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_input_refusals.py#L248-L256) |
| A valid report could be refused with `database is locked` under load. Under `development`, a used report could then be accepted again | C12 | [`test_replay_many_processes.py::test_a_record_gets_its_turn_when_the_lock_is_free_only_for_moments`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_many_processes.py#L327-L336) |
| A `report.v1` could name `ai_run`, and nothing checked its content | C9 | [`test_misuse_refusals.py::test_a_report_v1_that_names_ai_run_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_misuse_refusals.py#L175-L205) |
| **Clients that send many requests and read no answer blocked the server, without a key.** See S6 in section 5 | none | [`test_misuse_refusals.py::test_a_connection_with_too_many_requests_waiting_is_dropped`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_misuse_refusals.py#L100-L109) |
| In the development mode, a web page open on the same machine could run audits | none | [`test_misuse_refusals.py::test_the_development_mode_refuses_web_pages_of_other_hosts`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_misuse_refusals.py#L142-L163) |
| Differential privacy: too little Gaussian noise above epsilon 1, and a budget of NaN that never ran out | out of scope | [`test_dp_review.py::test_the_sigma_delivers_the_stated_delta_at_every_epsilon`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_dp_review.py#L87-L92), [`test_dp_review.py::test_an_invalid_budget_or_starting_spend_is_refused_not_treated_as_no_limit`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_dp_review.py#L189-L208) |
| The encrypted functions accepted input that the plaintext ones refuse | out of scope | [`test_primitive_input_domains.py::test_the_encrypted_path_refuses_the_same_input`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_primitive_input_domains.py#L168-L172) |
| The experimental revocation check dropped the warning about an unsafe trust store | out of scope | [`test_revocation_public_gate.py::test_the_storage_warning_survives_a_listed_action`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_revocation_public_gate.py#L135-L147) |

**Candidate 6 is larger than candidate 5.** Candidates 4 and 5 took only fixes from `master`. This one takes all of it, so it also has two additions:

- **`ai_run` v2, a draft format** (C19): an in-toto statement in a DSSE envelope. `verify` now reads it too, so part of `verification.py` is new.
- **An opt-in signing key for the HTTP server** (C20).

To see all changes: `git diff e0c26e2 d001551`. The code in `src/` differs from `master` at `29a1b57` in one line (the last row of the table) and the
version number. Two tests that could fail by chance are also corrected. What candidate 5 fixed over candidate 4 is in the
[earlier version of this brief](https://github.com/BAder82t/regaudit-fhe/blob/29a1b57bce87eed1f3e62906cffa7fd3d01c0828/docs/releases/REVIEW_BRIEF_0.3.0.md). The commit
holds that earlier version too, so use this page and not the copy inside it.

The library signs evidence (Ed25519 over canonical JSON, `report.v2`) and verifies it against a trust store and a
policy held by the verifier. The central claim is narrow: **under a strict profile, a verifier accepts a report only if
it was signed by a key the verifier enrolled, for that issuer and that kind of evidence, and its signed contents were
not changed.** A signature shows who made a claim, not that the claim is true or that any computation ran. A report
does not prove compliance or encryption.

"Strict profile" means `confidential`, `high-assurance` or `secure-v1`. **The default everywhere is `development`**
(library `VerificationPolicy()`, `verify_trusted`, `verify`, `evaluate`), which is weaker. See section 5.

## 2. Build and test

You need git, Python 3.10 or later (the maintainer's run used CPython 3.12) and network access to PyPI. Use Linux or
macOS and a non-root account. GitHub's checks of `master` also run the suite under `umask 002`.

```sh
git clone --branch release/0.3.0-rc6 https://github.com/BAder82t/regaudit-fhe.git
cd regaudit-fhe
git rev-parse HEAD 'HEAD^{tree}'      # must print the commit and tree in section 1
umask 022
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev,server]"
```

Run every test this brief cites (they are in these files):

```sh
python -m pytest tests/test_ai_run.py \
  tests/test_ai_run_v2.py \
  tests/test_ai_run_v2_attacks.py \
  tests/test_ai_run_verification_cases.py \
  tests/test_canonical_v2.py \
  tests/test_cli_signing_key_passphrase.py \
  tests/test_cli_trust_scope.py \
  tests/test_concordance_semantics.py \
  tests/test_dp_review.py \
  tests/test_envelope_object_exact_types.py \
  tests/test_evidence_policy.py \
  tests/test_f09_issuer_substitution.py \
  tests/test_fairness_undefined.py \
  tests/test_input_refusals.py \
  tests/test_migration_operator_declared.py \
  tests/test_misuse_refusals.py \
  tests/test_plain_report_claims.py \
  tests/test_primitive_input_domains.py \
  tests/test_replay_expiry_edge.py \
  tests/test_replay_local.py \
  tests/test_replay_many_processes.py \
  tests/test_replay_migration.py \
  tests/test_replay_policy_floor.py \
  tests/test_replay_shared_and_omitted.py \
  tests/test_replay_storage_policy.py \
  tests/test_report_v2.py \
  tests/test_revocation_public_gate.py \
  tests/test_server_availability.py \
  tests/test_server_signing.py \
  tests/test_storage_policy_paths.py \
  tests/test_trust_add_storage.py \
  tests/test_trust_entries.py \
  tests/test_trust_store_durability.py \
  tests/test_trust_store_storage_policy.py \
  tests/test_verification_engine.py \
  tests/test_verify_trusted.py
```

On macOS this gave 2,994 passed, 10 skipped, in about eight minutes. Eight of those skips are places that need TenSEAL. With the `fhe` extra
installed it gave 3,153 passed, 2 skipped, and on Linux (Python 3.13, non-root, one file at a time) 3,121 passed, 34 skipped. The macOS ACL tests
skip there. pytest may warn that it could not remove old temporary directories; that does not affect the result.

Full suite, which also needs the TenSEAL extra (it has wheels for some platforms and
interpreters only):

```sh
pip install -e ".[dev,server,fhe]"
REGAUDIT_REQUIRE_TENSEAL=1 python -m pytest tests/ -q --gate --gate-dir test-gate \
  --cov=regaudit_fhe --cov-fail-under=80
```

The expected last word is `TEST GATE: PASS`; the ledger is `test-gate/test-gate-ledger.txt` and
[docs/TEST_GATES.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/TEST_GATES.md) explains it. Build and check the distributions:

```sh
pip install "build==1.6.1" "twine==7.0.0"
SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" python -m build --outdir dist .
twine check dist/* && python scripts/check_release_metadata.py --dist dist --tag v0.3.0
```

The maintainer's runs of this commit on 2026-12-29 passed lint, `mypy`, `bandit`, the full suite with 90.50% coverage (6,744 passed,
6 skipped on macOS arm64, CPython 3.12), the sdist tests (6,692 passed, 58 skipped) and `pip-audit`, and built the wheel
`5734c61e1253b4c6a82d760fa062cce0ce3ba432bccea1e2d46d952b29b52f23` twice with the same hash. On Linux (arm64, Python 3.13) the full suite,
run one file at a time, gave 6,709 passed and 41 skipped. One test file (`test_ckks_producer_claims.py`) needs about 4 GB of memory. The
[release rehearsal on GitHub](https://github.com/BAder82t/regaudit-fhe/actions/runs/52624785476) (Linux, Python 3.10 to 3.13) passed on 2026-12-30
and built a wheel with the same hash.

## 3. Where to look

In order of importance:

| File | What it decides |
|---|---|
| [verification.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py) | the verdict: identity, key lifecycle, freshness, audience, replay |
| [report_v2.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py) | signed fields, strict parsing, what a timestamp binds |
| [canonical.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/canonical.py) | the signed bytes and the strict JSON parser |
| [trust.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trust.py) | trust store parsing, issuer names, loading from disk |
| [replay.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/replay.py) | replay records, stored floors, migration |
| [ai_run.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run.py) | the AI evaluation statement format |
| [ai_run_v2.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run_v2.py), [trusted.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trusted.py) | the draft v2 statement, and which format a report is |
| [evidence_policy.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/evidence_policy.py) | a buyer's rules on top of verification |
| [_storage_policy.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_storage_policy.py) | whether another local account could change a file |

Secondary: [_trust_lifecycle.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_trust_lifecycle.py), `_store_write.py`, `_key_file.py`,
`cli.py` and [server.py](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/server.py). Design documents:
[TRUST_SPEC.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/TRUST_SPEC.md), [THREAT_MODEL.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/THREAT_MODEL.md),
[REPORT_FORMAT.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/REPORT_FORMAT.md), [MIGRATION_0.3.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/MIGRATION_0.3.md).

## 4. Claims to test

Please try to break each one. The cited tests show the intended behaviour on the cases they cover, not that the claim
holds in general.

### Verification

**C1. The signature is checked with the enrolled key, never the key inside the report.** An unknown `key_id` is
refused. Without a trust store a report is never accepted.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L635-L996).
Tests: [`test_verification_engine.py::test_signature_by_another_key_is_invalid`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L130-L143),
[`test_verification_engine.py::test_unknown_issuer_key_id`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L185-L189),
[`test_verification_engine.py::test_embedded_pem_and_signed_fingerprint_must_match_the_registered_key`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L200-L207),
[`test_verification_engine.py::test_self_signed_without_trust_material_is_never_accepted`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L146-L155).

**C2. Changing a signed field is detected.** The signature is domain-separated. Timestamps and the embedded public key
are outside it; the latter must equal the enrolled key.
Code: [`report_v2.py` `AuditEnvelopeV2.signing_input`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py#L231-L233), [`report_v2.py` `AuditEnvelopeV2.sealed_digest`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py#L235-L247).
Tests: [`test_report_v2.py::test_every_identity_field_is_covered_by_the_signature`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_report_v2.py#L109-L136),
[`test_report_v2.py::test_signature_is_not_valid_over_the_bare_canonical_body`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_report_v2.py#L101-L106),
[`test_ai_run.py::test_changed_value_after_signing_is_not_trusted`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run.py#L98-L103).

**C3. Ambiguous input is refused** on the strict parsing path (`verify_trusted`, `verify`, `/v1/verify`): duplicate keys,
non-finite numbers, byte order mark, trailing data, unknown `report.v2` fields, a digest with a trailing newline, more
than 4 MiB or 64 levels. A report given as Python objects may hold only plain values, up to about 16 MiB of JSON text.
`parse_envelope` stays lenient for `report.v1`.
Code: [`canonical.py` `loads_strict`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/canonical.py#L133-L167), [`report_v2.py` `parse_envelope_strict`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py#L849-L886), [`report_v2.py` `AuditEnvelopeV2.from_dict`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py#L301-L445).
Tests: [`test_canonical_v2.py::test_loads_strict_refuses_duplicate_keys`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_canonical_v2.py#L88-L91),
[`test_canonical_v2.py::test_loads_strict_refuses_excessive_depth`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_canonical_v2.py#L145-L148),
[`test_canonical_v2.py::test_loads_strict_refuses_oversized_input`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_canonical_v2.py#L140-L142),
[`test_verify_trusted.py::test_duplicate_keys_nan_and_trailing_data_in_text_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verify_trusted.py#L189-L197),
[`test_report_v2.py::test_unknown_fields_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_report_v2.py#L182-L198),
[`test_report_v2.py::test_a_signed_value_with_a_trailing_newline_is_never_trusted`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_report_v2.py#L645-L658).

**C4. Under a strict profile an enrolled key cannot sign under another issuer's name.** The store must name the issuer
of every key, and an issuer only stated through `trust migrate` is refused. An envelope object built by a caller with
substituted types is refused.
Code: [`verification.py` `VerificationPolicy.__post_init__`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L178-L260), [`verification.py` `_is_untrusted_object`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L582-L602).
Tests: [`test_f09_issuer_substitution.py::test_substituted_issuer_in_a_v2_report`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_f09_issuer_substitution.py#L137-L139),
[`test_f09_issuer_substitution.py::test_the_real_cli`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_f09_issuer_substitution.py#L285-L296),
[`test_envelope_object_exact_types.py::test_the_finding_a_substituted_issuer_through_a_str_subclass_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_envelope_object_exact_types.py#L145-L154),
[`test_migration_operator_declared.py::test_every_strict_profile_refuses_it_and_says_why`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_migration_operator_declared.py#L308-L313).

**C5. A key is limited to its scope** (deployments, primitives, parameter-set pin). The pin is compared with a hash computed
from the signed `parameter_set`, not only with the hash the signer states. And `ai_run` must be named
explicitly: an entry with no `primitives` list does not cover it.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L635-L996), [`trust.py` `_parse_entry`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trust.py#L452-L502).
Tests: [`test_verification_engine.py::test_registered_scope_is_enforced`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L236-L254),
[`test_ai_run.py::test_an_unscoped_entry_cannot_issue_ai_run`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run.py#L112-L118),
[`test_ai_run.py::test_an_entry_scoped_to_other_primitives_cannot_issue_ai_run`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run.py#L106-L109).

**C6. A retired or compromised key is refused unless authenticated time and a fresh trust history say otherwise.** An
unknown compromise time refuses everything. The library ships no timestamp verifier and produces no authenticated
history: a caller that supplies either is trusted. `development` can opt into signer-asserted time for retired keys.
Code: [`verification.py` `_apply_key_lifecycle`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L999-L1070), [`verification.py` `_evaluate_timestamps`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L488-L528).
Tests: [`test_verification_engine.py::test_retired_key_without_chronology_is_refused_by_default`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L415-L420),
[`test_verification_engine.py::test_retired_key_signed_after_retirement_is_refused_even_with_a_valid_token`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L461-L466),
[`test_verification_engine.py::test_compromised_key_ignores_signer_asserted_time_even_in_development`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L557-L564),
[`test_verification_engine.py::test_compromised_unknown_boundary_rejects_all_even_with_chronology`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L567-L575).

**C7. Audience and age are enforced** when configured. Strict profiles require a maximum age. `issued_at` is the
signer's statement.
Code: [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L635-L996).
Tests: [`test_verification_engine.py::test_audience_is_enforced_when_both_sides_name_one`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L678-L684),
[`test_ai_run_verification_cases.py::test_outside_development_a_named_audience_needs_a_verifier_id`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_verification_cases.py#L159-L166),
[`test_verification_engine.py::test_max_age_and_future_dated_reports`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L687-L696).

**C8. One public key cannot be enrolled under two key ids**, so a compromised key cannot be relabelled.
Code: [`trust.py` `_require_unique_keys`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trust.py#L407-L417), [`trust.py` `TrustStore.__post_init__`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trust.py#L529-L590).
Test: [`test_trust_entries.py::test_same_key_under_two_key_ids_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_entries.py#L185-L194).

### AI evaluation evidence

**C9. The `ai_run` statement has a closed vocabulary** with bounded sizes and finite numbers, no regulation mapping and
no differential-privacy block. It records what the issuer states; nothing re-runs the evaluation.
Code: [`ai_run.py` `validate_result`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run.py#L102-L184), [`report_v2.py` `_check_statement`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/report_v2.py#L448-L466).
Tests: [`test_ai_run.py::test_malformed_results_are_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run.py#L138-L172), [`test_ai_run.py::test_ai_run_cannot_carry_dp_or_regulations_claims`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run.py#L189-L193).

**C10. A buyer's policy can only narrow what verification accepted.** `evaluate_evidence` verifies the report itself, a
policy cannot enrol an issuer, and a policy that breaks a rule is refused, parsed or built in Python. A rule that names a `unit` fails if a claim it
is about uses another unit. A rule that omits `unit` or
`dataset_sha256` matches any; a policy that omits issuers, keys or subject does not restrict them.
Code: [`evidence_policy.py` `evaluate_evidence`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/evidence_policy.py#L303-L380), [`evidence_policy.py` `parse_policy`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/evidence_policy.py#L192-L229), [`evidence_policy.py` `_rule_code`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/evidence_policy.py#L286-L300).
Tests: [`test_evidence_policy.py::test_a_policy_cannot_enrol_an_issuer`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_evidence_policy.py#L256-L260),
[`test_evidence_policy.py::test_bad_policies_are_refused_never_defaulted`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_evidence_policy.py#L266-L350).

**C11. With replay recording on, a rejected report is not used up, and an accepted one is accepted once** by verifiers
sharing one replay file, also when several processes with several threads use it at the same time, and every accepted report
stays in the file.
Code: [`evidence_policy.py` `evaluate_evidence`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/evidence_policy.py#L303-L380).
Tests: [`test_ai_run_verification_cases.py::test_with_recording_a_report_the_buyer_rejects_is_not_recorded`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_verification_cases.py#L500-L513),
[`test_ai_run_verification_cases.py::test_a_report_recorded_by_another_verifier_during_the_evaluation_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_verification_cases.py#L539-L545).

**C19. An `ai_run` v2 statement gets no weaker checks than v1.** The signature covers the exact payload bytes, and `verify` reads every
field again from those bytes. The key comes only from the trust store; the DSSE `keyid` is a hint that is not used. Key status, scope, audience,
age and replay follow the same rules, and a v1 report and a v2 statement with the same key and run id count as one. The format is a draft:
[specification](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/predicates/ai-run/v2/README.md).
Code: [`ai_run_v2.py` `parse_ai_run_v2`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run_v2.py#L490-L557), [`ai_run_v2.py` `statement_view`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run_v2.py#L593-L633), [`ai_run_v2.py` `verify_statement_signature`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/ai_run_v2.py#L636-L642), [`verification.py` `verify`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L635-L996).
Tests: [`test_ai_run_v2.py::test_the_key_comes_from_the_store_never_from_the_envelope`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_v2.py#L555-L559),
[`test_ai_run_v2.py::test_a_hand_built_object_cannot_answer_for_its_bytes_in_any_profile`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_v2.py#L703-L720),
[`test_ai_run_v2_attacks.py::test_the_same_statement_in_other_bytes_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_v2_attacks.py#L217-L220),
[`test_ai_run_v2_attacks.py::test_a_run_id_is_accepted_once_across_both_formats`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_v2_attacks.py#L663-L675),
[`test_ai_run_v2_attacks.py::test_a_key_used_outside_its_scope_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_ai_run_v2_attacks.py#L506-L516).

### Replay and files on disk

**C12. Recording is atomic, live entries are never evicted, and a forged report cannot use up a genuine run id.** Outside
`development`, a store failure refuses the report.
Code: [`replay.py` `SqliteReplayCache.record`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/replay.py#L998-L1051), [`verification.py` `_apply_replay`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L1073-L1107).
Tests: [`test_replay_local.py::test_concurrent_records_of_one_id_admit_exactly_one`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_local.py#L75-L91),
[`test_replay_local.py::test_capacity_exhaustion_fails_closed_and_never_evicts_live_entries`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_local.py#L62-L72),
[`test_verification_engine.py::test_a_forgery_cannot_burn_a_genuine_audit_run_id`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L724-L732),
[`test_verification_engine.py::test_confidential_replay_failure_is_fail_closed`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_verification_engine.py#L837-L850).

**C13. Raising `max_age` against an existing replay file does not make an old report acceptable again.** This needs the
shipped SQLite cache; a caller's own cache without `bind_max_age` has no such floor.
Code: [`verification.py` `_bound_max_age`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/verification.py#L368-L392), [`replay.py` `SqliteReplayCache._bind_floor`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/replay.py#L846-L878).
Tests: [`test_replay_policy_floor.py::test_the_finding_raising_max_age_no_longer_accepts_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_policy_floor.py#L70-L77),
[`test_replay_shared_and_omitted.py::test_two_services_on_one_file_do_not_accept_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_shared_and_omitted.py#L61-L70),
[`test_replay_shared_and_omitted.py::test_a_later_run_that_omits_max_age_does_not_get_thirty_days`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_shared_and_omitted.py#L104-L109),
[`test_replay_policy_floor.py::test_a_third_party_cache_without_the_method_still_works_and_has_no_floor`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_policy_floor.py#L214-L218).

**C14. A strict profile refuses a trust store or replay file that another unprivileged account could change**, directly,
through a directory or link, or (on macOS) an ACL. A known exception is in section 5 (S1).
Code: [`_storage_policy.py` `resolve_file`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_storage_policy.py#L248-L274), [`_storage_policy.py` `resolve_directory`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_storage_policy.py#L188-L241), [`_storage_policy.py` `file_problem`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_storage_policy.py#L277-L288),
[`trust.py` `_read_store_file`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/trust.py#L326-L359), [`replay.py` `SqliteReplayCache._storage_state`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/replay.py#L786-L805).
Tests: [`test_trust_store_storage_policy.py::test_a_store_others_can_write_gives_no_verdict_even_after_it_is_changed`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_store_storage_policy.py#L122-L137),
[`test_replay_storage_policy.py::test_a_file_others_can_write_is_refused_and_left_alone`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L168-L175),
[`test_replay_storage_policy.py::test_an_acl_letting_others_change_the_file_is_refused_and_not_called_durable`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L307-L314),
[`test_storage_policy_paths.py::test_the_directory_holding_a_middle_link_is_checked_for_a_store`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_storage_policy_paths.py#L115-L120).

**C15. Store edits do not lose or launder entries.** `trust add` refuses a directory others can write, a write is old or
new and never torn, and `trust scope` needs the enrolled key's fingerprint.
Code: [`cli.py` `_trust_add_locked`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/cli.py#L554-L619), [`_trust_lifecycle.py` `scope`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_trust_lifecycle.py#L395-L437), [`_trust_lifecycle.py` `_write_atomic`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_trust_lifecycle.py#L199-L242).
Tests: [`test_storage_policy_paths.py::test_trust_add_does_not_keep_a_key_planted_while_it_runs`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_storage_policy_paths.py#L211-L220),
[`test_trust_store_durability.py::test_sigkill_during_write_leaves_old_or_new_never_torn`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_store_durability.py#L476-L504),
[`test_trust_add_storage.py::test_two_adds_that_overlap_both_land`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_add_storage.py#L156-L183),
[`test_cli_trust_scope.py::test_a_wrong_fingerprint_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_cli_trust_scope.py#L291-L298).

### Secondary

**C16. An encrypted signing key uses PBES2 with PBKDF2-HMAC-SHA256 (600,000 iterations) and AES-256-CBC.** The module
writes the ASN.1 wrapper itself because `cryptography` fixes a lower iteration count.
Code: [`_key_file.py` `encrypted_pkcs8_pem`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_key_file.py#L75-L111).
Tests: [`test_cli_signing_key_passphrase.py::test_the_encryption_is_pbes2_pbkdf2_sha256_600000_aes256cbc`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_cli_signing_key_passphrase.py#L152-L161),
[`test_cli_signing_key_passphrase.py::test_a_wrong_passphrase_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_cli_signing_key_passphrase.py#L305-L310).

**C17. `/v1/audit` authenticates before reading the body by default, and slow bodies are cut off.**
Code: [`server.py` `build_app`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/server.py#L1424-L1861), [`server.py` `_read_body`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/server.py#L1200-L1299).
Tests: [`test_server_availability.py::test_auth_before_body_refuses_without_reading_or_parsing`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_server_availability.py#L628-L649),
[`test_server_availability.py::test_a_body_slower_than_the_minimum_rate_is_answered_408_and_frees_the_budget`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_server_availability.py#L289-L307).

**C20. A server with a signing key signs only for callers with the `audit:sign` scope, and never falls back to a throwaway key.** `admin` does not
include that scope. A caller cannot choose the issuer, deployment, audience, run id or time. The server signs what it computes from the caller's input, true or not.
Code: [`_server_signing.py` `ServerSigner`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_server_signing.py#L117-L180), [`_server_signing.py` `ready_signer`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/_server_signing.py#L183-L245).
Tests: [`test_server_signing.py::test_signing_needs_its_own_permission`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_server_signing.py#L208-L230),
[`test_server_signing.py::test_a_caller_cannot_choose_the_identity`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_server_signing.py#L178-L192),
[`test_server_signing.py::test_a_file_others_can_read_or_write_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_server_signing.py#L307-L314).

### What a report states

**C18. A new report on plain data states no security level, and no report names a regulation the caller did not give.**
Signing a level above 0 for the `plaintext` backend, or 0 for any other backend, raises `ValueError`. The schemas allow 0 for
`plaintext` only. They still accept 128 there, because reports from 0.2.1 and earlier carry it. `security_bits` is what the
producer states; the verifier does not check it.
Code: [`reports.py` `parameter_set_to_sign`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/src/regaudit_fhe/reports.py#L248-L261), [envelope.v2.schema.json](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/schemas/envelope.v2.schema.json).
Tests: [`test_plain_report_claims.py::test_a_plain_report_signs_zero_and_is_trusted_and_valid`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_plain_report_claims.py#L50-L56),
[`test_plain_report_claims.py::test_the_command_line_signs_zero_and_no_label`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_plain_report_claims.py#L79-L84),
[`test_plain_report_claims.py::test_a_plain_report_cannot_be_signed_with_a_security_level`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_plain_report_claims.py#L89-L91),
[`test_plain_report_claims.py::test_an_encrypted_backend_cannot_be_signed_with_the_plaintext_zero`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_plain_report_claims.py#L106-L113),
[`test_plain_report_claims.py::test_the_schema_allows_zero_for_plaintext_only`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_plain_report_claims.py#L117-L134).

## 5. Out of scope, known limits, open decisions

**Out of scope:** the encrypted (FHE) backends, `dp.py`, the experimental `revocation` commands, the portal application
(`portal/`, pinned to 0.2.1), and an experimental separated-execution protocol on another branch. Findings there are
welcome but are not part of the claim.

**Known limits.** Tell us if one is wrongly scoped.

- `development` accepts a substituted issuer name with a trust store that states no issuers (bare or `keys` form):
  [`test_f09_issuer_substitution.py::test_verify_trusted_with_its_default_policy`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_f09_issuer_substitution.py#L202-L210). It notes `ISSUER_UNBOUND`.
- `development` does not require a maximum age, replay checking or an audience, only warns about an unsafe trust store,
  and accepts a report when the replay store fails.
- Enrolment is what the operator types. There is no root of trust, signed trust bundle or authenticated distribution.
- Time is the signer's statement unless you pin a timestamp verifier. None is bundled.
- Replay protection is local to one file. A second verifier with separate state accepts the same report. A deleted or
  restored file forgets.
- Storage checks keep out other local accounts only, not the same account, an administrator or a restored backup.
  Linux ACLs are inferred from group mode bits.
- Strict guarantees assume no hostile code in the verifier's own process.
- Without a configured signing key, the HTTP server's audit reports are signed with a fresh key and can only be `SELF_SIGNED_ONLY`.
  They come from plaintext functions in both cases.
- Expired replay records are deleted by the verifier's clock. If it jumps ahead, a used report can be accepted again after the clock is
  corrected. This holds for every profile.
- The encrypted concordance function still computes a stand-in for the C-index. Its results say so.
- The [threat model](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/THREAT_MODEL.md) lists further limits: ordinary random numbers for the privacy noise, build tools
  not pinned by hash, and some odd inputs that are accepted.
- `ai_run` is attribution only: free-text units and methods, no sample size, confidence interval, evaluation-code
  digest or execution attestation.
- Canonical number formatting is Python's; a verifier in another language would need RFC 8785 or an equivalent.
- An encrypted key file is only as safe as its passphrase. Encryption is optional.

**Still open from the review of candidate 4.** I know of no use of any of these against anyone. "0.2.3" means that the
published version has it too. None of them makes a strict profile accept a report from a key that is
not enrolled, unless another local account can change the trust store first (S1). Please tell us if one is rated too low.

| ID | Problem | 0.2.3 | What to do |
|---|---|---|---|
| S1 | **Correcting the mode is not enough (medium).** An account that opened the trust store or replay file while its mode was too open keeps that handle, and can still write after `chmod 600`. No check can see this. The refusal now says so, and `DEPLOYMENT.md` describes the replacement | no such check | Put a new, reviewed copy in place of the old file, in a folder only you can use |
| S2 | A hard link made by another account stops strict verification and store edits, until the file is replaced | n/a | Use a 0700 folder |
| S3 | Another local account that holds the lock makes `trust` commands fail, now after 30 seconds and with a message | n/a | Use a 0700 folder |
| S4 | An account that can read the replay file can block recording. Reports are then refused, not accepted | yes | `chmod 600` the file |
| S5 | Several enrolled keys together can still fill the replay store. One key alone can use at most 90 % | yes | One replay file per issuer, or a larger limit |
| S6 | **Corrected.** The brief for candidate 5 said that a client that does not read its answer holds a connection for up to 10 seconds. That was wrong: clients that kept sending blocked the server for longer. Now a connection is closed after 10 seconds, or with more than 8 requests waiting. In a local test, 256 such clients still made health checks fail for about 4 seconds | same limits | A proxy with a connection limit per address |
| S7 | Input digests of small data sets can be guessed. The threat model now says so | yes | Do not share such reports with people who may not see the inputs |

**Open decisions.** O8 in [TRUST_SPEC.md section 13](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/TRUST_SPEC.md), trust-anchor custody, is on **hold**:
who holds the anchor, who approves, rotation quorum, recovery and first distribution are not designated. So
anchor-signed bundles, durable monotonic history, `high-assurance` historical acceptance and a shared replay store are
not implemented (sections 4.5, 11.1 and C.1). No timestamp authority has been selected (O9).

## 6. The four 0.2.1 advisories

These four are not fixed in 0.2.x, 0.2.3 included. The changes below are unreleased.

| Advisory | Change in the candidate | Test | Left open |
|---|---|---|---|
| [Issuer attribution](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/advisories/issuer-attribution-0.2.1.md) | Strict profiles refuse a store without issuers or with migrated-only issuers, and refuse caller-built objects with substituted types (C4) | [`test_f09_issuer_substitution.py::test_substituted_issuer_in_a_v2_report`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_f09_issuer_substitution.py#L137-L139), [`test_envelope_object_exact_types.py::test_the_finding_a_substituted_issuer_through_a_str_subclass_is_refused`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_envelope_object_exact_types.py#L145-L154) | **Not fixed under `development`, the default:** bare and `keys` stores still give `TRUSTED` for the wrong issuer, and so does the substituted-type object ([`test_envelope_object_exact_types.py::test_limit_development_is_not_covered`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_envelope_object_exact_types.py#L274-L278)). The mitigation (an `entries` store) still applies. |
| [Replay limitations](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/advisories/replay-limitations-0.2.1.md) | A stored floor stops a raised or omitted `max_age` (C13); an identifier now lives through its expiry instant, closing the `clock_skew=0` case; old replay files must be migrated | [`test_replay_policy_floor.py::test_the_finding_raising_max_age_no_longer_accepts_a_report_twice`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_policy_floor.py#L70-L77), [`test_replay_expiry_edge.py::test_a_report_is_not_accepted_twice_at_exactly_issued_at_plus_max_age`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_expiry_edge.py#L44-L56), [`test_replay_migration.py::test_a_published_file_is_refused_until_migrated`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_migration.py#L100-L109) | Separate, lost or restored stores; the verifier's clock; a caller's own cache without a floor; `development` accepts when replay state is unavailable. |
| [Replay file permissions](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/advisories/replay-file-permissions-0.2.1.md) | Strict profiles refuse an unsafe file or path; new files are `0600` (C14) | [`test_replay_storage_policy.py::test_a_file_others_can_write_is_refused_and_left_alone`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L168-L175), [`test_replay_storage_policy.py::test_a_new_file_is_0600_whatever_the_umask`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L154-L162) | `development` still uses the file and reports `replay_durable: false` ([`test_replay_storage_policy.py::test_development_keeps_working_but_does_not_call_an_unsafe_file_durable`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L426-L431)). The advisory says it will warn; `verify` prints no warning about the replay file. Records are unauthenticated ([`test_replay_storage_policy.py::test_limit_the_same_account_can_still_erase_the_records_and_nothing_notices`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_replay_storage_policy.py#L555-L564)). |
| [Trust store permissions](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/docs/advisories/trust-store-permissions-0.2.1.md) | Strict profiles refuse an unsafe store or path; `trust add` creates `0600`, keeps an existing mode and refuses an unsafe store (C14, C15) | [`test_trust_store_storage_policy.py::test_a_store_others_can_write_gives_no_verdict_even_after_it_is_changed`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_store_storage_policy.py#L122-L137), [`test_trust_add_storage.py::test_new_store_is_created_owner_only_whatever_the_umask`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_add_storage.py#L85-L93) | `development` loads the store, warns and can report `TRUSTED` for an added key ([`test_trust_store_storage_policy.py::test_development_still_loads_it_warns_and_is_not_protected`](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/tests/test_trust_store_storage_policy.py#L302-L307)). A change made before the mode was corrected is not detected. A store built in memory is not checked. |

The advisory texts describe the storage checks as being on the pull request #65 branch. They are now in `master` and in
this candidate, and still in no release.

## 7. Reporting findings

Email **b@vaultbytes.com**, subject `regaudit-fhe security`, as [SECURITY.md](https://github.com/BAder82t/regaudit-fhe/blob/d001551edadb98d5bfecbc5c2c10f8926e1a0e60/SECURITY.md) describes. Please do
not open a public issue for a vulnerability. For each finding give the claim number, the profile, a reproduction and
the impact. Please also say what you did not look at.
