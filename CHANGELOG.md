# Changelog

## 0.3.0 — release candidate 6, frozen 2026-12-29 for outside review; not published

AI-assisted engineering work; not an audit and no production assurance. This candidate is not published until the outside review is
done, and nothing in it is security-qualified before then. This section lists what changed after candidate 3, and the next one what candidate 3 already had. Both
belong to 0.3.0.

### Wrong results fixed

- **`audit concordance` now gives the exact C-index.** The command line, the HTTP server and `audit_concordance` used a smooth
  stand-in for the sign function, which pulled every result towards 0.5. A perfect ranking of 100 rows was reported as 0.66
  instead of 1, and a good and a mediocre model looked alike. **All published versions have this problem, so compute earlier
  results again.** They now compute Harrell's C-index exactly. This also counts a pair with an event and a censoring at the same time.
  - Results have a new member `estimator`: `harrell-exact.v1`, or `harrell-surrogate.sign-poly-d3.v1` for the encrypted
    function and `c_index_circuit_d6`, which still compute the stand-in. Copies of `concordance.output.schema.json` from
    older versions refuse the new member, so update yours.
  - Verification gives the informational code `CONCORDANCE_NOT_EXACT` for a concordance report without the exact value. The verdict does not change.
  - The stand-in no longer depends on the padding. It was off by up to 0.1 more if the number of rows was not a power of two.
- **`audit fairness` refuses a rate that is undefined.** If a group had no positive labels, or none predicted, the missing
  rate was taken as 0. This could report a breach that did not exist, or no breach where nothing was measured. All published versions
  have this problem. The input is now refused with exit code 2 or HTTP 422, and the message names the rate. In Python, `on_undefined="indeterminate"`
  returns `None` instead.
- **Differential privacy:** `gaussian_sigma` adds enough noise for an epsilon above 1. Before, the real delta could be more than 100 times the
  stated one, for example at epsilon 20 and delta 1e-9. For an epsilon up to 1 nothing changes.

### Security fixes

- **Two verifier processes can share one replay file again without losing records.** Under a strict profile every use of the
  replay file opened and closed it for the storage check. On Linux and macOS this drops the file locks of the whole process, so
  with several processes and threads the same report could be accepted twice and accepted records could be lost. No published
  version has this problem. The check no longer opens the file, and within one process only one thread at a time uses replay
  files, so other threads wait for it. If your own code reads the replay file, do it from another process.
  A process that waits for the file asks for it every few milliseconds, for up to 5 seconds. Before, it could be refused with
  `database is locked` while another process recorded without a pause.
- **`trust add`, `retire`, `revoke` and `scope` wait for each other when they reach one store by different names.** The lock was on
  the folder of the path as given, so an edit through a symbolic link could undo a revocation made at the same time. An edit also writes only if the locked
  folder still holds what it read, so a folder that is moved or replaced meanwhile makes it fail instead of losing entries.
- **A parameter-set pin is compared with the signed parameters** (also in 0.2.2). It was compared with the hash that the signer
  states, and an extra member in `parameter_set` hid a wrong hash. An enrolled signer could so sign other parameters than the pinned ones and
  stay `TRUSTED`. The hash is now computed from `parameter_set`, and a report is refused if that is not possible.
- **The HTTP server limits four more kinds of costly requests** (also in 0.2.2). See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
  - Request line and headers are limited to 64 KiB, also with `REGAUDIT_FHE_HEADER_TIMEOUT_S=0`. This needs no key to exploit, so
    update a server that is reachable without a proxy.
  - An invalid audit input gets at most ten schema errors, not one per element.
  - Objects count towards `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS` and `REGAUDIT_FHE_VERIFY_MAX_ELEMENTS`, and bodies are parsed outside the
    event loop. A malformed `/v1/verify` body can now get 503 instead of 422 while the server is busy.
  - One caller can hold at most a quarter of `REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES`, and gets 503 with `"reason": "ingress_share"`
    beyond that. The rate limit of `/v1/audit` now applies before the body is read.
- **Smaller changes to verification.** These refuse or mention more than before:
  - A timestamp verifier is called for at most 16 timestamps, and not for a report whose signature is wrong.
  - A `report.v1` report must name `Ed25519` as its algorithm, and a primitive that exists if the trust entry lists none. Members
    of it that nothing reads give the informational code `UNSIGNED_MEMBERS_IGNORED`, and a refusal under a strict profile.
  - If a key has a `not_before` date, a report dated in the future is refused.
  - `verify_envelope` and `verify_envelope_or_raise` with `require_verified_timestamp` also refuse a report without a timestamp.
  - `TrustStore.as_legacy_dict` leaves out keys that are retired, revoked or compromised, or have a parameter-set pin.
- **Smaller changes to stored files.** The owner of `/` is checked, and a volume that ignores file ownership is refused. A refusal
  says that the file must be replaced, see [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#replacing-a-file-that-others-could-change).
  `evaluate --policy` checks who could change the policy file. `trust migrate` warns if others could have changed the source. An
  edit of a trust store waits at most 30 seconds for its lock. One key can use at most 90 % of the replay store.
- **Smaller changes to the command line and server.** `verify` exits with 2 if revocation files are given while revocation is off.
  The server does not start with a replay file while replay checking is off. It limits `/v1/verify` bodies to 4 MiB, disconnects
  a client that does not read its answer for 10 seconds, accepts only short plain request IDs, writes plain ASCII logs, and does
  not take the client address from a header.
- **The signing key file of the server gets the same checks**: the owner of `/`, and volumes that ignore file ownership. The message
  about open permissions says to make a new key if another account could have read it.

- **`PrivacyAccountant` refuses a budget or a starting spend that is not a valid number.** A budget of NaN never ran out, and a
  negative starting spend allowed more releases than the budget.
- **A client can have at most 8 requests waiting on one connection.** The server closes the connection beyond that. A few hundred clients that sent many
  requests and read no answer could block it, health checks included, without a key. All published versions have this problem.
- **The development mode refuses requests from web pages of other hosts.** It has no authentication, so any page open in a browser on that machine could run audits.
- **A `report.v1` that names `ai_run` is refused** with `PRIMITIVE_NOT_ALLOWED`. Nothing checked its content. This library never issues one.
- **The experimental revocation check keeps the storage warning.** Under `development`, `verify` notes `TRUST_STORE_STORAGE_UNSAFE` if
  another account could have changed the trust store. The note was missing when a revocation list named one of its keys. Strict profiles
  refuse such a store before that.
- **The encrypted functions refuse what the plaintext ones refuse**, such as labels other than 0 and 1. Drift, encrypted or not,
  refuses a histogram with negative or no mass, and audit inputs must be one-dimensional.

### Added

- **`ai_run` v2, a draft format.** `regaudit_fhe.ai_run_v2` writes and reads an AI evaluation statement as an in-toto Statement v1 in a DSSE
  envelope with one Ed25519 signature. `verify`, `verify_trusted` and `evaluate` accept it next to `ai_run` v1, with the same
  rules for the trust store, key status, audience, age and replay. It always needs a trust store. The HTTP server's `/v1/verify` does not
  read it, and the experimental revocation check refuses it. Fields may still change. See [the format](docs/predicates/ai-run/v2/README.md).
- **The HTTP server can sign with a real key (opt-in).** Set `REGAUDIT_FHE_SIGNING_KEY`, `REGAUDIT_FHE_SIGNING_KEY_ID`,
  `REGAUDIT_FHE_SIGNING_ISSUER` and `REGAUDIT_FHE_SIGNING_DEPLOYMENT_ID`, or pass any `KeyProvider` as `ServerConfig.signer`, and
  `/v1/audit/*` returns a `report.v2` that a verifier who enrolled the key can trust. Encrypted keys and a fixed audience are
  supported. The server refuses to start if the key cannot be used, and never falls back to a throwaway key. Callers need the new
  `audit:sign` scope as well as `audit:run`; **`admin` does not include it**. Without the settings nothing changes. The server
  signs whatever an authorised caller sends: see [DEPLOYMENT.md](docs/DEPLOYMENT.md#signing-with-a-real-key).

### Changed

- **A report names no regulation unless the caller does.** `envelope(...)` and `envelope_v2(...)` used to sign the
  `REGULATION_MAP` labels, such as `NYC_LL144`, when `regulations` was left out. They now sign an empty list, and so do
  `regaudit-fhe audit` and the HTTP server's `/v1/audit/*` routes. `regulations=` works as before. To keep the old labels, pass
  `regulations=REGULATION_MAP["fairness"]` (or the primitive you use). Older reports verify with the same result.
- **A report on plain data no longer states a security level.** With the `plaintext` backend, `parameter_set.security_bits` is
  now `0`; it was `128`, a field default, although nothing was encrypted. This covers `envelope(...)`, `envelope_v2(...)`,
  `ai_run` v1 reports, `regaudit-fhe audit` and the HTTP server. Signing a plaintext parameter set that states another
  number raises `ValueError`, and so does signing `0` for any other backend. The default for an encrypted backend is still `128`.
  - Both envelope JSON Schemas now allow `0` for the `plaintext` backend, and still require at least 128 for any other. They
    accept every report they accepted before. **The schemas published up to 0.2.1 refuse `0`**, so update your copy if you
    validate reports yourself.
  - `parameter_set_hash` of a plain report changes, so a pin on it must be updated. Verification does not read
    `security_bits`: versions 0.1.0 to 0.2.1 verify the new reports, and older reports verify with the same result.
- **A policy rule that names a `unit` now fails if a claim it is about uses another unit** (`RULE_n_UNIT_MISMATCH`). Before, such a claim was ignored. An issuer could list one data file under two input names and state 0.93 `fraction` for one and 10 `percent` for the other, and a rule for `fraction` accepted the report without mentioning the second value. A report that gives one metric in different units for different data files now needs `dataset_sha256` in the rule.
- A time with an impossible UTC offset, such as `+00:99`, is refused. It used to be read as one hour and 39 minutes. This applies to every time that is read: in reports, trust stores and revocation files. Offsets with minutes 00 to 59 are read as before.
- A report passed as Python objects may hold only plain values: text, bytes, numbers, `None`, lists, tuples, dicts, numpy numbers and numeric numpy arrays. Any other type is refused, for example a `deque`, a set, an iterator, or a numpy array of text or objects. `verify` with the `development` profile used to accept some of these. The other profiles are stricter already, and reports read from text or a file hold only plain values.
- `verify` refuses a report object whose `audience` is not a list or tuple of names. Text was matched on any part of it, so an object signed with `audience="not-buyer-x"` was accepted by a verifier named `buyer`. The format already requires a list, so `verify_trusted` and reports read from text or a file were not affected.
- An `EvidencePolicy` or `Rule` built by hand follows the same rules as `parse_policy`, and raises `PolicyFormatError` if it does not. They took any value before: `allowed_issuers="not-eval-lab-x"` accepted the issuer `eval-lab`, a policy with no rules accepted every trusted report, and an unknown comparison was treated as `==`. The allow-lists may be a list, tuple, set or frozenset. A policy saved with `pickle` is checked when it is loaded. Policies read with `parse_policy` are not affected.
- A report passed as Python objects is refused if its JSON text would be longer than about 16 MiB. The limit for text and files is still 4 MiB.

### Fixed

- The time `24:00:00` is refused on every Python version. Python 3.14 reads it as midnight of the next day, so the same report could get another verdict there.
- `verify_trusted`, `verify` and `evaluate_evidence` refuse a report object that was made without its fields. They used to raise `AttributeError`.
- `verify` refuses a report object with a value of the wrong type in a field, such as a number where a list belongs, with `MALFORMED_ENVELOPE`. It used to raise `TypeError`, `ValueError` or `RecursionError`.
- `parse_policy` raises `PolicyFormatError` for a policy given as a Python dict whose field names are not strings.
- Error messages that quote a report or a policy are at most 2,000 characters. A long field name could make one almost as large as the report.
- A small Python value that holds the same list many times can no longer keep the strict parser or `verify` busy. Its size counts every time it is used, and `verify` measures the whole report before it reads any field. The timestamps of an `ai_run` v2 statement are counted and measured before they are copied. Reports read from text or a file could not do this.

## 0.3.0 — changes up to release candidate 3

AI-assisted engineering work; not an audit and no production assurance. Up to candidate 3, report formats, signed fields,
canonicalisation and schemas are unchanged, apart from the additive `ai_run` primitive under Added. Default verification verdicts are unchanged, with the authorized exceptions under
Changed, below and in the section above.

**Published v0.2.1 has none of these changes, including the storage refusals below, so do not assume it is protected.** See the advisories in [docs/advisories/](docs/advisories/). This section describes the experimental code from pull request #65, which is not independently security-qualified. v0.3.0 is unreleased and subject to security acceptance.

**Before upgrading, read [docs/MIGRATION_0.3.md](docs/MIGRATION_0.3.md). Under `confidential` and `high-assurance`, a trust store without issuers is refused and `trust migrate` does not satisfy them: build a new
store with `trust add`. Any replay file written by a published version is refused until you migrate it.**

### Added

- **`ai_run` evidence and buyer-side policy checks.** An `ai_run` report is a `report.v2` envelope in which the issuer signs a statement about one AI evaluation run: a model digest, the digests of the inputs used, and named metric claims. It uses the existing signature, trust-store, key-lifecycle and replay checks. The verifier does not fetch the model or the dataset, does not re-run the evaluation and cannot tell whether a value is true, so this is attribution of a claim, not certification, audit or regulatory approval. The report carries no regulation mapping.
  - `regaudit_fhe.ai_run` builds and strictly validates the statement (closed fields, claim kinds and input roles; bounded sizes; finite numbers).
  - `regaudit_fhe.evidence_policy` applies a buyer's rules after verification (issuer and key allow-lists, maximum age, subject digest, metric thresholds) and returns accept or reject with one reason code per failed check. A policy can only narrow what verification accepted. A policy that does not parse is refused.
  - **With replay recording on, `evaluate_evidence` records a report only when the decision accepts it.** It starts by checking the replay store and applying the rules of the buyer. It then does a second verification and records the report. A report that the rules reject is not used up. The second verification rejects the same report as a replay if another verifier records it in between, so the report is only accepted once. A report that is already recorded gets `NOT_TRUSTED` before the rules are run. The new `PolicyDecision.verification` field stores the verification that the decision is based on, and its reasons show when the cause was `REPLAY_DETECTED`. This is not part of `to_dict()`. In candidate `5e4f6ab` a report is recorded when it passes verification. This is done before the rules are run, so a report that the rules reject is still used up there. With replay checking off, the default, a report can be evaluated any number of times. Replay protection is local to one replay store and is checked per signed report (key id and `audit_run_id`), not per claim.
  - **A trust entry must name `ai_run` in its `primitives` list to be trusted for it.** An entry with no `primitives` list still means every audit primitive, and does not extend to `ai_run`.
  - `regaudit-fhe trust add --primitive NAME` scopes an enrolled key to the primitives named. The option can be given more than once. A key can now be enrolled for `ai_run` without the need to edit the store file by hand. Unless the option is given an entry covers every audit primitive but not `ai_run`, as before. `trust list` shows the primitives of a scoped entry. If `verify` refuses a report with `PRIMITIVE_NOT_ALLOWED` we can now see how to enrol the key on stderr.
  - `regaudit-fhe trust scope` changes which primitives an enrolled active key is trusted for. `--primitive NAME` (repeatable) replaces the entry's list and `--all-audit-primitives` removes it. The `--fingerprint` needs to be the same as the one of the enrolled key. This is needed because adding a primitive trusts the key for more than it was. Like `trust retire` and `trust revoke` it is a local edit of this verifier's file. It takes the store lock and writes atomically with a `.prev` backup. It keeps the file's mode and refuses a store that another account could have changed. It only changes the `primitives` member and does not move `as_of`. `trust add` still never replaces an enrolled entry. Its refusal and the hint for `PRIMITIVE_NOT_ALLOWED` now point to `trust scope`.
  - The new `regaudit-fhe evaluate` command allows us to run `evaluate_evidence` from the command line on a report, a trust store and a policy file. It exits with 0 if the report is accepted, 1 if it is rejected, 2 if the input is invalid or the usage is wrong and 3 if the trust store or the replay store is unusable or verification is not possible. It verifies using the development profile by default without checking the replay store. `--profile`, `--max-age-seconds`, `--replay-db` and `--replay-mode` work the same as in `verify` but with `--replay-mode record` a report is only recorded if it is accepted. See [docs/CLI.md](docs/CLI.md#ai-evaluation-evidence-ai_run).
  - The `report.v2` schema gains `ai_run` in its `primitive` enum. The six audit primitives, their schemas and the `audit` command are unchanged. Not yet available in the Portal, which is pinned to the published engine.

- **The CLI signing key can now be encrypted using a passphrase.** `regaudit-fhe keygen --passphrase-file FILE` or
  `--passphrase-env NAME` writes the private key as an encrypted PKCS#8 PEM. It uses PBES2 with PBKDF2-HMAC-SHA256 at
  600,000 iterations and AES-256-CBC so OpenSSL can read this key as well. `audit --signing-key` needs
  `--signing-key-passphrase-file FILE` or `--signing-key-passphrase-env NAME` to read this key. There is no option to
  add the passphrase in the command line. The passphrase file cannot give any access to group or others, the same as
  the key. `audit` exits 2 if an encrypted key is not given with a passphrase or if the passphrase is wrong. It also
  does so if a passphrase is given for an unencrypted key. The key file and the passphrase file are now opened once
  and checked as opened, so a file swapped in after the check is never read and a named pipe that nobody writes to
  does not block. Nothing else changes if we don't use these options except for the `keygen` reminder on stderr which
  now names them. The `keygen` output has `"encrypted": true` for an encrypted key. The encryption only protects a
  copied key file as well as the passphrase does. The experimental `revocation` commands still only allow us to use an
  unencrypted key.

### Documentation

- The documentation, the Dockerfile label and a few help and docstring strings now say what the code does. The HTTP server's `/v1/audit/*` routes run the plaintext functions and sign with an ephemeral key (self-signed `report.v1`); no encrypted path exists in the server, and the `[fhe]` extra does not change that. A signature shows who signed a claim, not that the computation was correct or encrypted. `security_bits` and parameter sets are what the signer configured or declared, not an achieved security level. Replay protection is local to one verifier, timestamps are the signer's claim unless a token is verified, and differential-privacy parameters are self-declared and not validated. The encrypted backend and the DP layer are experimental and have not been independently qualified.
- `docs/RELEASE_PROCESS.md` describes the maintainer's own checks plus automated gates, and states that independent expert review has not been performed and is not enforced by any gate. New [docs/releases/ERRATUM_2026-11-19_REVIEW_WAIVER_WORDING.md](docs/releases/ERRATUM_2026-11-19_REVIEW_WAIVER_WORDING.md) explains the limits of the review wording in the 0.1.1 and 0.2.0 records, which are unchanged.
- The frozen revocation proposal is not edited, because a test pins it by digest.

- `THREAT_MODEL.md` now says what the encrypted functions encrypt: the encrypted fairness function encrypts only the predictions, labels and group masks are plaintext multipliers, and breach and drift decisions are plaintext comparisons. The design documents under `docs/specs/` are marked as design intent, not what ships. Test tolerances are described as test envelopes, not proven bounds, and the degree-3 sign polynomial makes the concordance C-index an approximation (it differed from the exact value by 0.04 to 0.05 on three random 16-row draws). The Gaussian-mechanism docstring in `dp.py` no longer says the classic noise formula is safe above epsilon 1; it is not (epsilon 10, delta 1e-5 gives an actual delta of about 2.3e-5). `examples/regulator_verify_signature.py` uses `verify_report` with an explicit trust policy and shows an enrolled issuer, a stranger and an edited report as three distinct outcomes; the README and SECURITY.md link the review-wording erratum.

### Tests and CI

- **The `openfhe` CI job is skipped on a pull request that cannot affect it.** A new `changes` job runs `scripts/openfhe_lane_needed.py` over the files the pull request changed (three-dot diff, so only its own changes) and the 13-minute `openfhe` job runs unless none of them is under `src/`, the gate machinery `tests/_gate*`, `tests/test_openfhe_backend.py`, the pinned wheel, `pyproject.toml` or `ci.yml`. A push to `master`, a manual run and any non-pull-request event always run it, and an empty or unreadable change list means run. `tests/test_openfhe_lane_paths.py` pins the rule and the workflow wiring. Branch protection is unchanged.
- **Portal: tests hold `/api/setup` to what it may say.** New `portal/tests/test_setup_no_leak.py` feeds the status page hostile or broken configuration, trust-list and replay files, in the home folder and outside it, and asserts that the response never holds a traceback, a Python file name, a full path, or a value from a file. The only file content it may show is an identifier the administrator wrote (an unknown configuration member name, a key id, an issuer name), and the issuers list is capped at 300 characters with invisible characters made visible. This is the evidence behind treating CodeQL alert 187 (`py/stack-trace-exposure`) as a false positive. (The one gap it found, an uncapped identifier inside an error message, is closed by the entry under Changed.)
- **An `openfhe` CI job executes the OpenFHE backend.** New job in `ci.yml` (Linux x86_64, Python 3.12) installs `[dev]` plus the OpenFHE wheel pinned by hash in `scripts/openfhe-requirements.lock`, imports the package without the repo's guarded import (which would turn a failure into a silent skip), links the wheel's own `libgomp.so` as `libgomp.so.1` when the system has none, runs a new `openfhe` gate scope, and fails unless the ledger's `openfhe-ckks` line says `executed` with at least 10 tests passed and none failed or skipped. Before this, no OpenFHE ciphertext path ran in CI. Executing is not qualifying: the OpenFHE tests do not cover provenance, drift or disagreement accuracy, depth budgets, a real-context parameter set, key custody or serialization, and concordance is unsupported. The main matrix is unchanged.
- **Test gate.** `pytest --gate` writes a ledger that separates mandatory security tests that passed, failed or were unexpectedly skipped from declared optional skips and tests blocked by a missing dependency. A mandatory test that fails, skips without a declared reason, or goes missing fails the gate. CI runs it with `REGAUDIT_REQUIRE_TENSEAL=1` on the interpreters that have TenSEAL wheels. An unexecuted backend is reported as not qualified; OpenFHE is not exercised by CI today. See [docs/TEST_GATES.md](docs/TEST_GATES.md). A passing gate is accounting, not an audit.

- **The test gate is now identity-based and refuses invocations that hide required tests.** The first version counted tests before pytest's own deselection, so `--gate` with `-k`, `--deselect`, `--collect-only` or `-m` could print PASS with mandatory tests not run. The gate now checks a reviewed inventory of required test identities (`tests/_gate_inventory.json`, with a body hash per test; `scripts/gate_inventory.py --check` and `--write`), refuses selection options, `--collect-only`, node-id arguments and xdist (including through `PYTEST_ADDOPTS` or ini options), and writes a ledger of expected, collected, deselected, executed, passed, failed, skipped and missing tests. A skip rule can excuse a mandatory test only if it names that test, with an environment and an anchored reason. The `release-gate` job and the sdist test run, which were ungated, now run under named scopes (`--gate-scope release-gate`, `--gate-scope sdist`); a test checks that every CI pytest run carries `--gate` or a scope. The gate still cannot catch a weakened helper, fixture or code under test, tests outside the inventory, or a runner that never passes `--gate`. See [docs/TEST_GATES.md](docs/TEST_GATES.md).

### Changed

- **Request bodies now have to keep up a minimum rate.** A body gets `REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S` seconds (default 20) and every `REGAUDIT_FHE_BODY_MIN_RATE` bytes received (default 500) add one second. This is how Apache `mod_reqtimeout` works with `body=20,MinRate=500`. A body that falls behind gets `408` with `"code": "BODY_TOO_SLOW"` on `/v1/audit` and `/v1/verify`. Its share of the body budget is released at once. Before, a client sending one byte every few seconds would wait for the request timeout and would get `504`. A client that keeps up 500 bytes per second is never cut off by it, but the request timeout still bounds the whole request. With the default 30 s request timeout a trickling client is cut off about 10 s sooner, and the gain is larger when the request timeout is raised. Turning off the limit can be done with `REGAUDIT_FHE_BODY_MIN_RATE=0`. The idle timeout and its `BODY_TIMEOUT` code are unchanged. `ServerConfig` gains `body_min_rate_bps` and `body_min_rate_grace_s`.
- **`/v1/audit` now authenticates the caller before it reads the body.** `REGAUDIT_FHE_AUTH_BEFORE_BODY` now defaults
  to `1` and `ServerConfig.auth_before_body` defaults to `True`. A refused caller does not cost any reads or parses.
  An unauthenticated or unauthorised caller whose body is malformed (got `422`), exceeds the limit without a
  `Content-Length` (got `413`), stalls (got `408`) or arrives while the body budget is used up (got `503`) now gets
  `401` or `403`. Authorised callers do not see any difference. Setting `REGAUDIT_FHE_AUTH_BEFORE_BODY=0` returns to
  the 0.2 order. Any value other than `0` or `1` is now refused at startup. Any value other than `1` used to mean off.
- **A digest, a version or a timestamp with a trailing newline is refused.** Python's `$` also matches just before a final newline. Therefore, `report.v2` accepted a 64-character digest followed by `\n` in the model, dataset, and input commitments. It also accepted such a value in the `ai_run` input digests and the receipt digest, and an `algorithm_version` followed by `\n`. A report where the signer signed such a value verified as `TRUSTED`. These values are now refused when the report is read, with `BAD_VALUE`. `verify` exits with 2, `verify_trusted` returns `MALFORMED_REPORT` and the builders also refuse them. A timestamp with a trailing newline was already refused one step later, and now the pattern itself refuses it. Three parse refusal vectors are added to `tests/vectors/report_v2/vectors.json` and the golden constants are unchanged. The published 0.2.1 and the 0.3.0 candidate `5e4f6ab` have the same patterns.
- **Portal: a problem's text on the setup status page is capped at 600 characters.** The configuration, trust-list and file-check messages on `/api/setup` quote names from the administrator's own files (an unknown configuration member name, a key id) inside the engine's wording, so their length was the file's: a 20,000-character key id came back whole. They now go through the same `shown` helper the issuers list and the admin commands use: cut at 600 characters with " (shortened)" added, and each invisible character shown as a visible escape. Messages shorter than that are unchanged. Wording only: no check, verdict or file handling changes.
- **`fairness_encrypted` refuses an empty group.** A fairness audit with `group_a` or `group_b` holding no members now raises `ValueError` (`group_b has zero members; ...`) on the encrypted path, as the plaintext oracle and the slot circuit already did. Before this, the encrypted path clamped the denominator and returned numbers for a group with zero counts. The refusal runs before anything is encrypted. A caller that passed an empty group to `fairness_encrypted` and used the numbers will now get the error. A non-empty group with no label-positive rows is unchanged: every path clamps that denominator the same way. No report format, signed field or verdict changes.
- **Portal: the issuer statement says "listed", never "established".** The `issuer_trust` state values the Portal returns are now `listed`, `listed_with_limit` and `not_listed` (were `established`, `established_with_limit` and `not_established`), and the limit text says the match is only against the trust list the administrator configured and does not establish who holds the key. The freshness text for a report inside the age limit now begins "Within the limit" instead of "Passed" and adds that it says nothing about whether the report is accepted. Wording and state names only: no verdict, signature check or engine behaviour changes, and the page labels the user reads are the same. A script that reads the old state strings from the Portal's JSON must be updated.
- **`verify` states what a verdict does and does not establish.** `regaudit-fhe verify` writes a `claims:` block to stderr after every verdict, and `--response-format v2` carries a `claim_assessment`. Every verdict says "Encrypted execution not established." and that a signed report can authenticate a claim without proving that claim is true. Declared TenSEAL parameters, `security_bits` and depth are not read as encrypted execution, and a declared plaintext backend is described as a declaration, not as proof of plaintext execution. Stdout, the default JSON keys, the exit codes and every decision are unchanged. `GET /version` keeps its keys and adds `server_execution`. **Scripts that treated an empty stderr from a successful `verify` as a signal must read the exit code instead.** The portal no longer says a plaintext-backend report "states it was computed on plaintext". This is wording only: it adds no signed field, so a strict policy that requires evidence of encrypted execution needs a later report format.
- **`trust add`, `trust retire` and `trust revoke` tell a failed write from an unconfirmed one.** A write that failed before the store was replaced exits 2 and leaves the old store. A change that is in the store but whose directory sync failed exits 3 with "NOT confirmed durable", which is not a success: run the command again or `trust status`. An identical repeat of `trust add` now syncs again and exits 0 with `already_enrolled` (it exited 2); the same key id with a different key is still refused. These commands refuse where `flock` is unavailable, `retire` and `revoke` take the same directory lock as `trust add`, and only a lock failure says "cannot lock". `trust migrate` does not take the lock. See [docs/STORAGE_PLATFORM_NOTES.md](docs/STORAGE_PLATFORM_NOTES.md).
- **`verify --strict` is now a usage error (exit 2).** The flag selected no profile and changed no verdict, so a caller could believe it enforced something. It now stops before the report is read and names `--profile <name>` and the valid profile names. It is not an alias for any profile. Scripts that pass `--strict` must switch to `--profile`; see [docs/MIGRATION_0.3.md](docs/MIGRATION_0.3.md).
- **`--replay-db` together with `--replay-mode off` is a configuration error (exit 2).** The file would never be read, so replay protection was silently disabled. The message says so and names `--replay-mode check` and `record`. This also covers the case where the mode is off only because it is the default.
- **`verify` states the effective profile on stderr** (when `--profile` is given, or when stderr is a terminal). stdout and the exit codes are unchanged. The default profile is still `development`, which is not a high-assurance profile.
- **`trust add` writes the store more carefully.** A new store is created with mode 0600 whatever the umask (it was 0644); an existing store keeps the mode it has. The read-modify-write takes an advisory lock on the store's directory, so two overlapping `trust add` runs no longer lose an entry, and the file and its directory are synced before the command returns. The lock is advisory, covers cooperating processes on one local filesystem, and does not protect against the same account, an administrator or a network filesystem. See [docs/STORAGE_PLATFORM_NOTES.md](docs/STORAGE_PLATFORM_NOTES.md). The store format is unchanged.

- **A signed parameter set is read from what the backend built, not from a default, a label or an argument (B-12).** Report formats, schemas, the default signed values and their hashes are unchanged: `ParameterSet()`, `CKKSParams().to_envelope_parameter_set()` and the default `build_d6_context()` signed through `parameter_set_from_ckks_context` keep the hashes they had. What changes is what producers can sign:
  - `CKKSParams` refuses `HEStd_192_classic` and `HEStd_256_classic`. TenSEAL builds every context at SEAL's default 128-bit level and cannot request or read back another, so a claim of 192 or 256 bits could not be enforced. **Upgrade action:** use `HEStd_128_classic`.
  - `CKKSParams` refuses `ring_dim` above 32768, a coefficient prime of more than 60 bits, and a chain for which the ring has too few distinct primes. SEAL refuses all of these when it builds the context (the table had a 65536 entry that SEAL does not have).
  - `CKKSParams.to_envelope_parameter_set()` and `build_d6_context_from_params()` build a real context, read the ring dimension and chain back, compare the recorded limits with the installed SEAL, and show that the backend refuses above the 128-bit limit. Without TenSEAL, or if any of that cannot be shown, they raise `regaudit_fhe.fhe.BackendUnverified` and sign nothing. `to_envelope_parameter_set()` no longer works without the `[fhe]` extra.
  - `parameter_set_from_ckks_context` reads the ring dimension, chain and scale from the context. **A context built with a chain other than the default now signs its real chain, so its `parameter_set_hash` changes from before.** For example `CKKSParams()` built through `build_d6_context_from_params` signed a 9-prime chain for an 8-prime context, and now signs the 8-prime chain and equals `CKKSParams().to_envelope_parameter_set().hash()`. It refuses a `security_bits` other than the level the backend is shown to enforce (128), a `multiplicative_depth` the chain cannot carry, and an object that is not a real TenSEAL CKKS context. `security_bits` may be left out.
  - `parameter_set_from_openfhe_context` reads the ring dimension from the context (`GetRingDimension`) and refuses a context that cannot show one, where it used to sign twice the batch size. It refuses any level but 128, which is the level the builder requests. **OpenFHE has not been run against a real implementation for this change:** the ring-dimension call and OpenFHE's enforcement of the level are exercised only against stand-ins. The chain is still signed empty.
  - `build_d6_context` refuses a ring dimension for which the installed SEAL has no table entry, and checks that the context it built has the ring dimension and chain it was asked for.
  - Reports already signed are not affected and verify as before. Reports signed earlier by these functions cannot be told from correct ones by looking at them. See `docs/MIGRATION_0.3.md` section 4.
- **`verify --strict` is documented as having no effect.** It has done nothing since at least 0.1.0 and it selects no assurance profile, so use `--profile`. Verdicts and exit codes are unchanged. A later version will warn about it, and a later breaking change will remove it or make it a usage error. It will not become an alias for a profile.
- **Trust store storage under the strict profiles.** `confidential`, `high-assurance` and `secure-v1` refuse a trust store file owned by another account except root. They also refuse it if another account is able to write this file directly or through a directory above it. They also refuse symlinks. This is for `verify`, `serve`, the `revocation` commands and `VerificationPolicy` with a store from `TrustStore.from_json`. This does not protect against the same account, an administrator or a restored copy. See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#where-the-trust-store-can-live).
- **macOS ACLs are checked** for the trust store, the replay file, and the directories above them, under the strict profiles, and one that cannot be read fails closed. The `revocation` state and pin files have the same ACL and directory checks in all profiles.
- **`trust add`, `trust retire` and `trust revoke` refuse a store file another account could have changed, or a directory where others can write**, in all profiles. These commands will keep the mode of a store file they edit. `trust add` used to reset the mode to `0644`. `replay migrate` refuses a file with a second name or write ACL. It also refuses a file in a directory where others can write. For all of these this includes a directory that only a chain of symlinks goes through.
- **A failed `revocation enroll` will not leave a record behind** and can be tried again. This is not the case if the pin was already in place, where it will normally say that both are in place. After a crash between the two writes, the record would give nothing without a pin. `rebaseline` would be used to get it back.
- **Replay file storage under the strict profiles.** `confidential`, `high-assurance` and `secure-v1` refuse any replay file that another account owns or can write directly or through a directory above it. They also refuse any symlinks and other file types. New files are `0600` in all profiles. `replay_durable` is `false` for any unsafe file under `development`. This would not protect against the same account, an administrator, or a restored backup. More information can be found in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md#where-the-replay-file-can-live).
- **`revocation enroll` and `rebaseline` exit 3 for an unusable trust store**, where they used to exit with 2. A failed `rebaseline` will now leave the state record as it was. Before it would have changed it before finding that the pin file could not be saved. The exception is where the pin was already in place.
- **Upgrade action: `confidential` and `high-assurance` refuse a trust store that states no issuer (security, published
  0.1.0 to 0.2.1).** With a bare or `keys` store, any enrolled key could sign under any issuer name and get `TRUSTED` with
  `issuer_trusted` true, in every policy, and nothing in the output said so. The number of keys makes no difference. The policy now refuses
  such a store before reading a report: `PolicyError`, CLI exit 2, and `serve` does not start. Build a new store with `regaudit-fhe trust add`. See `docs/MIGRATION_0.3.md`. `development` and the lenient
  library paths keep their verdicts.
- **Upgrade action: the same profiles refuse an issuer that only `trust migrate --issuer` stated (`ISSUER_ENROLLMENT_UNAUTHENTICATED`).** That is an operator's assertion, and no authenticated enrollment exists. `development`
  accepts such a store and labels results `ISSUER_OPERATOR_DECLARED`. The record is `issuer_source` on each entry of the store, so it survives a copy, a move and `from_dict`. **Published versions refuse a migrated store (`verify` exits 3), which fails closed: keep the source store, which is left unchanged and is the way back.**
- With such a store in `development`, `reasons` gains `ISSUER_UNBOUND` and the CLI warns on stderr. `verify_envelope`'s result gains `issuer_bound`,
  which `to_dict` leaves out and `dataclasses.asdict` includes, and it raises a `DeprecationWarning`. `verify_receipt` does not warn, as its contract says. No verdict changes. Response format v2 gains `issuer_binding`.
- **An `entries` store holding an ambiguous issuer name no longer loads, in any profile.** One rule at enrollment, loading and migration: not empty, no leading or trailing
  whitespace, no whitespace other than U+0020, no control, zero-width, bidi or other invisible characters, and not only combining marks or blanks. Nothing is normalised. `verify` exits 3 and `serve` does not start. Signing is not
  covered, but only a store with no issuers can accept such a report.
- `trust migrate` says its issuers are a local operator's statement, in its output, `trust list` and `trust status`. `trust add`'s output gains `issuer_binding` and `authenticated_binding: false`.
- `confidential` and `high-assurance` refuse a `TrustStore` subclass (`PolicyError`), and issuer binding is worked out from validated records.
- Under the same profiles, `verify_report` gives `INVALID` with `MALFORMED_ENVELOPE` for an envelope object that is a subclass, has an added attribute, or has a field that is not plain JSON. A `str` subclass as `issuer` could otherwise answer the comparison and get `TRUSTED` for the wrong issuer. Reports read from JSON are not affected.
- **Upgrade action: a replay file written by a published version is refused until migrated.** It never recorded its policy,
  so nothing can reconstruct it. `SqliteReplayCache` raises `LegacyReplayFile`, CLI `verify` exits 3 and `serve` refuses to
  start. Run `regaudit-fhe replay migrate`, stating the earlier `max_age` or that it is unknown. If unknown, reports issued
  before the migration are refused (`REPLAY_HISTORY_UNKNOWN`). See `docs/DEPLOYMENT.md`.
- Replay: raising `max_age` against a replay store no longer takes effect. A report that had gone stale, or whose
  identifier had expired under the earlier setting, used to become acceptable again, so the same report could be accepted
  twice. The same happened with no one raising anything, when two services with different settings shared a file or a later run left
  `max_age` out. The store keeps a floor, the smallest effective `max_age` served. It only goes down and survives restarts. Only when
  the setting exceeds the floor, the floor is enforced and the result carries the informational
  `REPLAY_POLICY_FLOOR_APPLIED`. With `max_age` unchanged or lowered, verdicts are unchanged. See `docs/TRUST_SPEC.md` 6.1.
- The same for `trust_history_max_age` (`TRUST_HISTORY_FLOOR_APPLIED`), and a value above 24 hours is no longer honoured on
  any store: a caller with such a setting and a caller-supplied history older than 24 hours is now refused. If the floor
  cannot be used, no history counts.
- Replay: an identifier now lives through its expiry instant. With `clock_skew=0` a report first presented at exactly T was
  accepted again at exactly T+max_age; that second presentation is now `REPLAY_DETECTED`. Library only, since the CLI and
  server have no `clock_skew` option. No other verdict changes.
- A replay file with any database object beyond the exact expected ones (a trigger, view, index or table) is refused, at
  migration and at every use. A migration builds a clean new file and keeps the original as `FILE.pre-migration`.

### Added

- The `secure-v1` profile: `confidential` plus a fixed 24 hour trust-history window, the same on a new store, an existing store and with no store state, which a caller cannot set larger or
  smaller. The existing profiles keep their window rules and make no such claim.
- CLI `trust status`, `trust retire`, `trust revoke`: read-only lifecycle view, and one-way edits of an `entries`
  trust store (active to retired, active or retired to compromised; never re-dated, never loosened, never
  deleted). These edit a **local, unauthenticated file**; they are not authoritative revocation and do not
  distribute anything. Edits are validated, atomic, keep a one-generation `STORE.prev`, and preserve the store's
  permission bits (store and backup); symlinked stores are edited through the link. Legacy and bare-mapping stores
  are refused, not converted. See `docs/TRUST_LIFECYCLE_PROPOSAL.md`; the signed-revocation design is in
  `docs/TRUST_REVOCATION_PROTOCOL_PROPOSAL.md`. Output of `trust retire|revoke` is labelled LOCAL VERIFIER POLICY CHANGE
  (not issuer-authorised revocation) and states that rollback of the local file is undetectable.
- EXPERIMENTAL, off by default, nothing exported, no schema registered: signed revocation data under private modules, with
  `revocation` CLI commands, `trust migrate` and `verify --revocation-mode`. `high-assurance` with revocation off does not
  evaluate revocation. The default output of `verify` and `POST /v1/verify` is unchanged and does not say so; opt in with
  `verify --response-format v2` or `POST /v1/verify?response_format=v2` for an explicit `revocation_evaluation`. The revocation-aware `high-assurance` profile is unavailable and refuses, because no independently
  protected state store is qualified. `required` is available under the lower profiles on a local file store, which is not
  independent. The pin and recovery anchor are the root and the signer a delegate, with no independent approver and no quorum.
  See `docs/proposals/revocation-list.v1/IMPLEMENTATION_NOTES.md`.

### Documentation

- **`parameter_set.security_bits` is documented as a producer declaration that nothing checks.** It is not a measured
  security level, a valid signature does not substantiate it, and `verify` never reads it. The CLI, the server and the
  default library path sign `backend: "plaintext"`, `poly_modulus_degree: 0` and `security_bits: 128` for a run that
  performed no encryption, in every published version from 0.0.2 to 0.2.1. A `192` or `256` from `CKKSParams` can be
  higher than the parameters support, because TenSEAL builds its context at SEAL's default 128-bit level (0.3.0 refuses
  these levels, see Changed). Verifying a
  report does not show that FHE execution occurred. This changes text only: no signed field, hash, schema or verdict
  changed. See `docs/REPORT_FORMAT.md`. The wording of `THREAT_MODEL.md`, `SECURITY.md` and `COMPLIANCE.md` that implied
  a verified 128-bit level was corrected.

## [0.2.3]

Corrects wrong results and closes security gaps in 0.2.2 and all earlier versions. No new audits. AI-assisted engineering work; not
an audit and no production assurance. Signing, canonicalisation and replay semantics are unchanged.

### Wrong results fixed

- **`audit concordance` now gives the exact C-index.** The command line, the HTTP server and `audit_concordance` used a smooth
  stand-in for the sign function, which pulled every result towards 0.5. A perfect ranking of 100 rows was reported as 0.66
  instead of 1, and a good and a mediocre model looked alike. **Compute earlier results again.** Harrell's C-index is now computed
  exactly. This also counts a pair with an event and a censoring at the same time.
  - Results have a new member `estimator`: `harrell-exact.v1`, or `harrell-surrogate.sign-poly-d3.v1` for the encrypted
    function and `c_index_circuit_d6`, which still compute the stand-in. Copies of `concordance.output.schema.json` from
    older versions refuse the new member, so update yours.
  - Verification gives the informational code `CONCORDANCE_NOT_EXACT` for a concordance report without the exact value. The verdict does not change.
- **`audit fairness` refuses a rate that is undefined.** If a group had no positive labels, or none predicted, the missing
  rate was taken as 0. This could report a breach that did not exist, or no breach where nothing was measured. The input is
  now refused with exit code 2 or HTTP 422, and the message names the rate. In Python, `on_undefined="indeterminate"` returns `None` instead.
- **Differential privacy:** `gaussian_sigma` adds enough noise for an epsilon above 1. Before, the real delta could be more than 100
  times the stated one, for example at epsilon 20 and delta 1e-9. For an epsilon up to 1 nothing changes.

### Security

- **`PrivacyAccountant` refuses a budget or a starting spend that is not a valid number.** A budget of NaN never ran out, and a
  negative starting spend allowed more releases than the budget.
- **The HTTP server disconnects clients that do not read.** A client can leave an answer unread for 10 seconds and have at most 8 requests waiting on one
  connection. Before, a few hundred clients could block the server, health checks included, without a key.
- **`TrustStore.as_legacy_dict` leaves out keys that are retired, revoked or compromised, or have a parameter-set pin.** The older
  functions accepted reports signed with such a key if they got this mapping.
- **`verify_envelope` and `verify_envelope_or_raise` refuse more.** With `require_verified_timestamp`, a report without a timestamp is refused.
  A key with a `not_before` date does not accept a report dated in the future. A key without a list of primitives accepts only the six audits.
- **The encrypted functions refuse what the plaintext ones refuse**, such as labels other than 0 and 1. Drift, encrypted or not,
  refuses a histogram with negative or no mass, and audit inputs must be one-dimensional.

## [0.2.2]

Security fixes only, for five problems in 0.2.1. No new features. AI-assisted engineering work; not an audit and no
production assurance. Report formats, schemas, canonicalisation and replay semantics are unchanged. New reports carry
`0.2.2` as their signer-asserted `algorithm_version` and `library_version`. The `/v1/audit` and `/v1/verify` limits below are
stricter, and so is the check of a parameter-set pin.

### Security

- **A parameter-set pin is compared with the signed parameters.** It was compared with the hash that the signer states, and an
  extra member in `parameter_set` hid a wrong hash. An enrolled signer could so sign other parameters than the pinned ones and
  stay `TRUSTED`. The hash is now computed from `parameter_set`, and a report is refused if that is not possible.
- **The HTTP server limits four more kinds of costly requests.** See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
  - Request line and headers are limited to 64 KiB, also with `REGAUDIT_FHE_HEADER_TIMEOUT_S=0`. This needs no key to exploit, so
    update a server that is reachable without a proxy.
  - An invalid audit input gets at most ten schema errors, not one per element.
  - Objects count towards `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS` and `REGAUDIT_FHE_VERIFY_MAX_ELEMENTS`, and bodies are parsed outside the
    event loop. A malformed `/v1/verify` body can now get 503 instead of 422 while the server is busy.
  - One caller can hold at most a quarter of `REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES`, and gets 503 with `"reason": "ingress_share"`
    beyond that. With `REGAUDIT_FHE_AUTH_BEFORE_BODY=1` the rate limit of `/v1/audit` applies before the body is read.

## [0.2.1] - 2026-11-01

Availability hardening of the HTTP server (`regaudit-fhe[server]`). AI-assisted engineering work; not an audit and
no production assurance. Library, CLI, schemas, signing formats, canonicalisation, trust decisions and replay
semantics are unchanged; the only source file changed since 0.2.0 apart from the version identifiers is `server.py`.
New reports carry `0.2.1` as their signer-asserted `algorithm_version` and `library_version`. Defaults of every 0.1.1
resource, concurrency and memory limit are unchanged.

### Changed (server, with the exact compatibility difference)

- A request body that sends nothing for `REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S` (default 10 s; `0` restores the old
  behaviour) is answered `408` (`code: BODY_TIMEOUT`) and releases its in-flight body budget; it used to hold it until
  the 30 s request timeout and get a `504`. Difference: a client that pauses more than 10 s between two chunks of a
  body (or between the headers and the body) now gets 408 instead of being allowed up to the request timeout. This
  is an idle timeout, not a minimum-rate policy: a steady drip stays connected until the request timeout, so
  reverse-proxy limits remain necessary.
- `POST /v1/verify` refuses a body deeper than `REGAUDIT_FHE_VERIFY_MAX_JSON_DEPTH` (16) or with an array or object
  wider than, or arrays totalling more than, `REGAUDIT_FHE_VERIFY_MAX_ELEMENTS` (65536) with
  `422 {"detail": "malformed envelope"}` before the strict envelope parse. Difference: such a body used to be parsed
  and answered `200` with an `INVALID` verdict. A genuine envelope (depth 4, at most about 3100 array elements, from the widest legal
  provenance result) is unaffected; the limits are exact at 16 and 65 536 (see `docs/DEPLOYMENT.md`).
- A schema `422` from `/v1/audit/{primitive}` truncates its detail at 2048 characters (a 0.5 MB body of 100 000
  wrong-typed elements used to be answered with 9.3 MB). Short details are unchanged.
- A client that disconnects while its body is read no longer leaves an unhandled exception in the server log.
- The server logs `verify_request_abandoned` when a `/v1/verify` request is cancelled (request timeout or server cancellation) while its
  verification may still complete; the log carries only the key id, no report content. In replay `record` mode such a
  verification still records the report as seen (unchanged); see `docs/DEPLOYMENT.md`.

### Added

- `REGAUDIT_FHE_AUTH_BEFORE_BODY` (default `0`, unchanged behaviour): `1` authenticates `/v1/audit` before the body
  is read and parsed.
- Real-socket regression tests (`tests/test_server_real_sockets.py`) and in-process tests
  (`tests/test_server_availability.py`).
- `docs/WALKTHROUGH.md`, an end-to-end walkthrough with documentation smoke tests.

### Fixed

- `examples/server_client.py` presents a loopback peer so that its development self-signed verify step runs.

### Known limitations

- The idle timeout is not a minimum-rate policy, and a reverse proxy limiting body size, connections, timeouts and
  rates is still required.
- The idle timeout measures wall-clock time on the event loop. An event-loop stall about as long as the timeout can
  answer `408` to a client that was still sending. At the 10 s default that takes a stall of about 10 s; a much lower
  setting makes it more likely.
- By default `/v1/audit` reads and parses the body before it authenticates the caller, and the strict parse runs on
  the event loop. `REGAUDIT_FHE_AUTH_BEFORE_BODY=1` changes the order for `/v1/audit`.
- A `504` from `/v1/verify` does not tell the client the outcome. In replay `record` mode the report may or may not
  have been recorded, depending on whether the timeout came before the verification was submitted (see
  `docs/DEPLOYMENT.md`).
- The trust limitations of 0.2.0 are unchanged: trust stores are local files with no authoritative revocation, the CLI
  private key is an unencrypted PEM (mode 0600), `backend` is signer-asserted, and nothing here proves that an FHE
  computation ran.
- Not qualified: Python 3.15, native Windows, the `[fhe]` Docker image and the OpenFHE backend.
- No external security audit and no regulator approval.

## 0.2.0 — 2026-10-31

Trust and usability release. AI-assisted engineering work; not an audit and no production assurance. Signing
formats, signed fields, canonicalisation, schemas and crypto backends are unchanged: reports signed by 0.1.0 and
0.1.1 verify under 0.2.0 (lenient `verify_report` verdicts are identical; checked against published-wheel
fixtures). **Read "Compatibility changes" before upgrading a deployed verifier.**

### Added

- `verify_trusted(report, trust_store)` returns `TRUSTED`, `SELF_SIGNED_ONLY` or `INVALID`; only `TRUSTED` is an
  acceptance (`.trusted`). The result has no truth value, a missing trust store raises `TypeError`, and a malformed
  report is `INVALID`, not an exception. `parse_envelope_strict` is the parser every acceptance path now uses.
- CLI: `keygen`, `trust add` (fingerprint-checked), `trust list`, and `audit --signing-key` (signs a `report.v2`
  with a long-lived key). The 0.1.1 input limits apply on these paths too (regression tests included).
- Backend and parameter-set consistency in the strict paths (`verify_trusted`, `regaudit-fhe verify`,
  `POST /v1/verify`, and `VerificationPolicy(check_provenance=True)`): an envelope whose signed `backend` differs from
  `parameter_set.backend`, or whose `parameter_set_hash` is not the hash of its `parameter_set`, is refused with
  `PROVENANCE_CONTRADICTION`. Evidence that is merely absent (a `parameter_set` without `backend`, or of a shape
  whose hash scheme this library does not know) is not refused; it is reported as `PROVENANCE_UNVERIFIABLE`. This
  is a self-consistency check on signer-asserted values, a bug detector rather than an adversarial control (a
  `parameter_set` of another shape is only reported as unverifiable); it does not prove that an FHE computation ran.

- Regression tests (`tests/test_cli_verify_output_no_secrets.py`) pin the fields `regaudit-fhe verify` prints and
  check, with synthetic keys and sentinel strings, that no private key material reaches stdout or stderr on the
  verdict, malformed-input and misuse paths (for example a private key file passed as the report). They back the
  triage of a CodeQL clear-text-logging alert (a boolean named `issuer_trusted`); they are not proof that every
  future logging path is safe.

### Compatibility changes

- `regaudit-fhe verify` and `POST /v1/verify` parse strictly. A `report.v1` whose JSON is not exactly what the
  library writes (unknown or missing members, coerced containers, duplicate keys, non-finite numbers, extra
  `receipt`/`timestamp` members) is refused: CLI exit 2 with nothing on stdout, HTTP 422 `malformed envelope`.
  Previously some of these were accepted. Library callers of `parse_envelope` and `verify_report` keep the lenient
  behaviour.
- The same two paths and `verify_trusted` now refuse `PROVENANCE_CONTRADICTION` envelopes (above). Reports written by
  this library never contradict themselves.
- Deprecations, return values unchanged: `verify_receipt` without trust material emits a `DeprecationWarning`
  once per process (in addition to the existing one-time `UserWarning`); `verify_envelope(...).valid` states that `True`
  includes self-signed reports (a setup that turns `DeprecationWarning` into an error will now raise on the first such call); `parse_envelope` and `verify_report` documents that they are not a strict acceptance path.

### Fixed

- `docs/DEPLOYMENT.md`: the environment-variable table listed stale defaults for `REGAUDIT_FHE_MAX_ARRAY_ELEMENTS`
  (`32768`), `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS` (`131072`) and `REGAUDIT_FHE_MAX_JSON_DEPTH` (`8`). The code has
  always used `131072`, `524288` and `4`, as the "Resource bounds" section says. Documentation only.

### Known limitations

- `trust add` enrols a key; it is not a key-lifecycle or revocation system. There is no retire or revoke command, no
  rotation workflow and no revocation distribution. A trust store file is edited by hand for status changes.
- The CLI private key is an unencrypted PEM, written mode 0600 and refused if group- or other-readable. Anyone who
  can read the file can sign as the issuer; there is no passphrase, environment-variable or KMS option. Protect it
  with filesystem permissions, an encrypted volume and a custody process, or sign through the library with a KMS/HSM
  backed signer.
- `backend` remains signer-asserted: a signer can sign a consistent claim of `tenseal-ckks` over a plaintext run, and a
  default library call signs `plaintext` even on the encrypted path.
- `regaudit-fhe verify` prints the report's own identifiers (`issuer`, `key_id`, `primitive`, `issued_at`,
  `regulations`, `parameter_set_hash`, `deployment_id`, `audit_run_id`) in its JSON verdict, even when the verdict
  is a refusal. They are never key material, but they are chosen by whoever produced the report, so treat them as
  untrusted text in downstream logs and tooling, and as potentially sensitive in some deployments. The free-form
  `result` is not printed.
- The 0.1.1 resource protections (input limits, admission gate, body budget, `413 INPUT_LIMIT_EXCEEDED`,
  `503 SERVER_BUSY`) are unchanged and also apply to the signed CLI path. The 0.1.1 residual-risk list (body-inactivity deadline, parse before authentication, body budget bounds bytes not
  memory, verify jobs continue after timeout, echoed 422 values, plain-text uvicorn 503) is unchanged.

## 0.1.1 — 2026-10-28

Defensive patch.

Defensive fixes and resource bounds from an AI-assisted security and resilience review of 0.1.0. This is not an
audit and gives no production assurance. No change to signing formats, schemas, `report.v1` / `report.v2`
verification results for well-formed reports, trust semantics or crypto backends: reports signed by 0.1.0
verify identically under 0.1.1 and the reverse. The only change in a freshly signed report is
`algorithm_version` (`"0.1.1"`). **Read "Changed" before upgrading a deployed server: some requests that 0.1.0
accepted are now refused.**

### Known limitations (not fixed in 0.1.1)

The new limits reduce denial-of-service exposure; they do not eliminate it, and they do not replace a reverse proxy
that limits request-body size, connections, timeouts and request rates. Known and still open:

- Request bodies are read, and strictly parsed, before the admission gate or the structure limits can refuse them;
  the strict parse of a large body before authentication costs tens of milliseconds on the event loop.
- A few slow clients that send a partial body can hold the shared in-flight body budget until the request timeout
  (default 30 s) ends; there is no separate body-inactivity deadline.
- The in-flight body budget bounds bytes being read, not the total memory of a request (copies and the parsed
  payload live on while a request waits for or holds a worker).
- A `/v1/verify` job already submitted keeps running after a timeout; in replay-record mode a client retry can then
  be flagged as a replay.
- Schema-validation 422 messages echo parts of the request, and uvicorn's own `limit_concurrency` 503 is plain text
  without `Retry-After`.

### Fixed

- **A non-finite audit result is no longer signed.** A schema-valid but overflowing input (for example
  coefficients of `1e308` on `/v1/audit/disagreement`) produced `NaN`/`Infinity`; `report.v1` signed the literal
  `NaN` while the HTTP layer delivered `null`, so the delivered report failed its own verification
  (`HASH_MISMATCH`) and `breach` read `false`. `envelope()` now raises `ValueError` for a non-finite result or `dp`
  block; `POST /v1/audit/*` answers 422 and `regaudit-fhe audit` exits 2. Library callers that signed a
  non-finite result now get `ValueError`.
- **`POST /v1/verify` answers 422 instead of 500 when a report's `primitive` is not a string.** A `report.v1`
  with a JSON array or object as `primitive` raised `TypeError` in the verifier when the trust-store entry
  restricts `primitives`. The verifier now refuses it (`PRIMITIVE_NOT_ALLOWED`) and the endpoint answers
  `422 {"detail": "malformed envelope"}`. A non-string `primitive` that 0.1.0 answered with HTTP 200 (for example
  `null` or a number) is now also answered 422 on this endpoint.
- **`POST /v1/audit/{primitive}` parses its body strictly**, as `/v1/verify` already did: a duplicate key,
  `NaN`/`Infinity` literal, byte-order mark, trailing data, empty body or non-object body is refused with HTTP 422
  (`request body is not strict JSON` or `request body must be an object`). Previously the last duplicate key won.
  The OpenAPI request body for this route is now a generic object.
- **The request timeout cancels the request.** It previously only stopped waiting: queued work still ran to
  completion after the 504.

### Added

- **Resource bounds for the HTTP server** (`docs/DEPLOYMENT.md`, "Resource bounds"; measurements in
  `docs/RESOURCE_BOUNDS_MEASUREMENTS.md`, `scripts/resource_bounds_*.py`). Not a replacement for a reverse proxy.
  - Input limits on `/v1/audit`, refused with `413` and a stable `INPUT_LIMIT_EXCEEDED` body:
    `REGAUDIT_FHE_MAX_ARRAY_ELEMENTS` (131072 per array and per object), `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS`
    (524288 array elements in total), `REGAUDIT_FHE_MAX_JSON_DEPTH` (4), `REGAUDIT_FHE_MAX_CONCORDANCE_SAMPLES`
    (8192; the concordance circuit is O(n^2)), `REGAUDIT_FHE_MAX_DISAGREEMENT_MODELS` (32; O(M^2) pairs),
    `REGAUDIT_FHE_MAX_PROVENANCE_BUCKETS` (1024) and `REGAUDIT_FHE_MAX_PROVENANCE_CELLS` (8388608). The last two bound
    the dense `(n_buckets, n_slots)` matrix the provenance primitive allocates: `n_buckets=8192` in a 100-byte request
    took about 520 MB. They are checked before schema validation on the HTTP route and in the shared dispatch used by
    the CLI and the library (`regaudit-fhe audit` exits 2).
  - A bounded admission gate: `REGAUDIT_FHE_MAX_CONCURRENT_AUDITS` (2) running, `REGAUDIT_FHE_MAX_QUEUED_AUDITS` (4)
    waiting for at most `REGAUDIT_FHE_QUEUE_WAIT_S` (5); everything else is answered `503` with code `SERVER_BUSY`
    and `Retry-After`. `/v1/verify` has its own gate (`REGAUDIT_FHE_MAX_CONCURRENT_VERIFIES`, 4).
  - A shared cap on request-body bytes being read at once, `REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES` (default: the
    larger of 32 MiB and twice the body limit), answered `503 SERVER_BUSY` (reason `ingress_budget`).
  - `regaudit-fhe serve` sets uvicorn limits and closes connections that never finish their request headers:
    `REGAUDIT_FHE_HEADER_TIMEOUT_S` (10), `REGAUDIT_FHE_TIMEOUT_KEEP_ALIVE_S` (5), `REGAUDIT_FHE_LIMIT_CONCURRENCY`
    (256), `REGAUDIT_FHE_TIMEOUT_GRACEFUL_SHUTDOWN_S` (20), `REGAUDIT_FHE_SWITCH_INTERVAL_S` (0.001).
  - Every one of these settings refuses to start the server on an invalid value; none can be silently disabled.
    This now includes `REGAUDIT_FHE_MAX_BODY_BYTES`, `REGAUDIT_FHE_RATE_LIMIT_PER_MIN` and
    `REGAUDIT_FHE_REQUEST_TIMEOUT_S`, which 0.1.0 parsed with a bare `int()`/`float()`: zero, negative, NaN,
    infinite, malformed, padded, signed, underscored or non-ASCII values, and absurdly large ones, are refused (a
    timeout of 0 or NaN answered every request, probes included, with 504; a rate limit of 0 meant 1 per minute).
    Valid values and unset variables behave as before. `regaudit-fhe serve` reports an invalid setting or in-flight
    budget as one `refusing to start:` line and exit code 2, not a traceback.

### Changed

- **Behaviour change for large inputs on `/v1/audit`:** requests that exceed the limits above now get `413`.
  0.1.0 accepted anything within the body limit, including `concordance` inputs that computed for tens of seconds
  to minutes and held a worker. Raise the `REGAUDIT_FHE_MAX_*` settings (and the memory limit) to restore the old
  behaviour for trusted callers.
- `/healthz` and `/readyz` are served on the event loop, not a worker thread.
- The runtime Docker stage removes `pip` (nothing is installed after the build) and `.dockerignore` excludes
  environment files, key material and coverage output from the build context.
- `SECURITY.md` named `0.0.7` as the current version; it now names `0.1.1`.
- This file: the 0.1.0 heading said "release candidate (NOT PUBLISHED)"; 0.1.0 was published on 2026-10-26.

## 0.1.0 — 2026-10-26

Published to PyPI on 2026-10-26 (git tag `v0.1.0`, revision `600066f`). Everything under the "0.1.0 —" headings
below shipped in this release. **0.1.0 is a Pre-Alpha release
with deliberate, behaviour-changing security defaults; read "Changed (breaking, deliberate)" in the
Phase 3A section and `docs/rc/RC_COMPATIBILITY_ASSESSMENT.md` before upgrading from 0.0.x.**

### Fixed

- **The JSON schemas are now included in the wheel and the sdist.** Every earlier release (0.0.2 to
  0.0.8) shipped without `schemas/*.schema.json`, so after a clean install `regaudit-fhe audit …`,
  `regaudit-fhe schema …` and any `load_schema` / `validate_*` call raised `FileNotFoundError`.
  The suite did not notice because it ran from a checkout where the loader found the files through
  its working-directory and repository-root fallbacks.
- **The schema loader reads only the installed package's `schemas/` directory.** It no longer falls
  back to `./schemas` or a repository-root `schemas/`. Callers who relied on a `schemas/` directory
  next to the working directory must stop; that directory could previously decide which schema
  validated a payload.

### Changed

- **Dependency floors were raised since 0.0.8:** `cryptography>=50.0.2` (was `>=42`), `tenseal>=0.3.16`
  (was `>=0.3.14`), `fastapi>=0.143.0` (was `>=0.115`), `uvicorn[standard]>=0.54.0` (was `>=0.30`),
  `pydantic>=2.14.0` (was `>=2`), plus higher floors for the development tools. The `dev` extra now
  also lists `setuptools>=70.1`. The suite passes with the runtime dependencies pinned at their floors.
- **The Docker base image moved from `python:3.12-slim-bookworm` to `python:3.14-slim-bookworm`.**
- `regaudit-fhe schema --list` and `/v1/schemas` now include `envelope.v2` (14 names, was 13).
- The `server` module no longer re-exports `VerifyRequest`, `verify_receipt`, `AuditEnvelope` or
  `BaseModel` (the request model was removed deliberately; the others were incidental imports).

- **`GET /readyz` now answers HTTP 503 (same JSON body, `"ready": false`) when the schema bundle cannot be
  loaded**, instead of 200. A probe that looks only at the status code now sees "not ready". `/healthz`
  is unchanged (200 while the process lives). If you scrape the old behaviour, read the `ready` field.

### Security fixes found by the AI-agent reviews of this candidate

- **The request-body limit now counts the bytes actually received on every route**, so a chunked body (no
  `Content-Length`) can no longer exceed it; the connection is answered with HTTP 413 as soon as the limit is
  passed, before authentication or parsing. Previously only `Content-Length` was checked, `/v1/audit/*` read and
  parsed an arbitrarily large chunked body before authenticating, and a 400 MiB chunked request raised the server's
  memory use by about 2.8 GB. Measured after the fix on a real uvicorn server: 200 MiB offered, response 413,
  memory unchanged.
- **Trust-store files are parsed with the strict JSON policy** (`loads_strict`): duplicate keys, `NaN`/`Infinity`,
  a BOM or invalid UTF-8 are now refused with `TrustStoreError`. Previously a duplicated key silently won, so a
  duplicate `"revoked"` entry could empty the revocation list and a duplicate key id could re-activate a
  compromised key. **Compatibility:** a trust store with such content (or a BOM) that loaded before is now refused.
- **A trust store in the legacy `keys`/`revoked`/`parameter_set_pins` form now refuses unknown top-level members.**
  A misspelt `"revokd": [...]` used to load with an empty revocation list, so a key meant to be revoked verified as
  `TRUSTED` (found by the adversarial review, reproduced on a real server). **Compatibility:** a legacy store with any
  other top-level member is now refused; the `entries` form already refused unknown members.
- Schema files and `regaudit-fhe audit --input` are read as UTF-8 regardless of the locale (two schemas contain
  non-ASCII text; under an ASCII locale loading them raised `UnicodeDecodeError`).
- An `OverflowError` inside a primitive (a huge integer) answers 422 like other inconsistent input.
- Inconsistent audit inputs that the schema cannot express (for example arrays of unequal length) answer HTTP 422
  instead of 500; the detail is logged server-side only.
- `regaudit-fhe verify --help` now says that `--allow-self-signed` outside the development profile exits 2 (it
  said 3, but the code returned 2).

### Release process

- The publishing workflow was rewritten **and renamed from `publish.yml` to `pypi-release.yml`** (the PyPI trusted
  publisher must be changed to the new file name, which also stops older commits that still contain the
  old, unguarded `publish.yml` from presenting the trusted name): the only trigger is a strict `vX.Y.Z` tag push (no `workflow_dispatch`);
  a `guard` job requires an annotated tag on the event commit that is reachable from the default branch;
  the tag, the source versions and the built wheel/sdist metadata must agree
  (`scripts/check_release_metadata.py`); the built wheel is installed and tested on Python 3.10-3.13 from
  outside the checkout before anything is signed; the digests recorded at build time are re-checked
  before upload; PyPI upload is confined to one job in the protected `pypi` environment; the default
  token has no permissions; third-party actions are pinned to commit SHAs. A `release-rehearsal` workflow
  runs the same build-and-test without publishing. `docs/RELEASE_PROCESS.md` lists what GitHub and PyPI
  settings must additionally be configured by the owner. None of this has been run on GitHub Actions.
- The build backend requirement is now bounded: `setuptools>=70.1,<85`.
- The sdist now ships `tests/` (helpers and data), `scripts/`, `schemas/` and `CHANGELOG.md`, so it can run the test suite against an installed wheel; `scripts/check_release_metadata.py` refuses an sdist that cannot, and a wheel or sdist with unexpected members or another project name.

### Known limitations carried into this release

- **The HTTP server is not hardened for direct exposure to untrusted clients.** There are no per-input
  resource caps on the audit primitives (for example the `provenance` bucket count grows memory with its square,
  and the request timeout answers 504 but does not cancel the worker), `X-Request-ID` has no length limit, a chunked 413 is logged as an unhandled exception and a client that disconnects mid-body on `/v1/verify` logs a traceback, `/readyz` checks one schema and caches the first successful load, the
  trust store is read once at start-up (revocation needs a restart), and the replay database is created with
  the process's default file mode. Run it behind a reverse proxy that enforces size, rate and time limits on
  every route.
- `verify_receipt(env)` without `strict=True` or trust material returns `True` for any envelope whose
  signature matches its own embedded key (documented; use `verify_envelope`/`verify_report` with a trust store).
- `/docs`, `/openapi.json`, `/healthz`, `/readyz` and `/version` are served without authentication by design (see `docs/DEPLOYMENT.md`).
- setuptools warns that the table-form `project.license` and the license classifiers stop being supported
  on 2027-02-18, and the sdist archive is not byte-reproducible (the wheel is).
- `requirements-dev.txt` is stale and not authoritative (see `docs/SUPPLY_CHAIN.md`).

### Tests

- `tests/test_installed_distribution.py` builds the sdist and wheel (and a wheel from the sdist),
  checks all 14 schemas are present, unpacks the wheel and runs it from a directory outside the
  repository (v1 and v2 sign/verify, schema validation). It also checks that the top-level
  `schemas/` copy (used by the Dockerfile) stays byte-identical to the packaged one. It needs
  `setuptools>=70.1`, which is now in the `dev` extra.

### Release notes

- `requirements-dev.txt` is a legacy convenience file, not an authoritative lockfile (see
  `docs/SUPPLY_CHAIN.md`).

## 0.1.0 — post-merge security maintenance

Follow-up to the security-maintenance change, from a retrospective (AI-assisted, static)
review. No change to the authentication design, the trust schema or any dependency *in that follow-up*; relative to the published 0.0.8 the dependency floors did change (see "Changed" under 0.1.0 above).

### Security

- **Explicit HMAC keys are validated.** `build_app(salt=...)` and
  `make_auth_dependency(salt=...)` now raise `ValueError` for a key shorter than 16 bytes
  (including empty) and `TypeError` for a non-bytes key. An invalid key is never replaced
  silently, and error messages never contain key material. Omitting `salt` (the default,
  and what `regaudit-fhe serve` does) still generates `os.urandom(32)`.
  **Compatibility:** an embedder passing a key under 16 bytes must now pass a longer,
  unpredictable one (`os.urandom(32)`). No shipped example, test or doc did so. Length is
  only a floor; it does not make a predictable key secure.
- **Structured logs keep one record on one line.** `json.dumps(ensure_ascii=False)` left
  U+0085, U+2028 and U+2029 unescaped, so Unicode-aware line splitters could see a forged
  second record in attacker-influenced text. They are now escaped (`\u0085` etc.); the JSON
  is equivalent and `\n` / `\r` were already escaped.

### Tests

- The FastAPI-dependent regressions moved to `tests/test_server_security_maintenance.py`.
  Only a missing FastAPI skips that module; a broken `regaudit_fhe.server` import now fails.
  The `_OnceFlag` and examples tests in `tests/test_security_maintenance.py` run in a
  `[dev]`-only environment (previously a module-level skip silently dropped them).

## 0.1.0 — security maintenance (CodeQL findings)

Confined to confirmed code-scanning findings; independent of any Phase 3B work and of
the trust schema. The full inventory and evidence are in
[docs/CODEQL_TRIAGE.md](docs/CODEQL_TRIAGE.md).

### Security

- **`/readyz` no longer returns exception text.** A failed schema load used to put
  `str(exc)` (which can contain file-system paths) in the response to an unauthenticated
  probe. It now reports `schema bundle unavailable`; the detail is written to the server
  log (`readyz_schema_unavailable`, fields `error_type` and `error`).
- **API bearer-token comparison uses HMAC-SHA256** keyed by the per-process random secret,
  instead of `SHA-256(salt + token)`. The digest is only ever used for a constant-time
  comparison; the comparison logic is unchanged.
  **Migration:** none is needed. The digests are computed at start-up from the configured
  keys, kept only in process memory, and never stored or transmitted, and the key is
  `os.urandom(32)` per process. The one derived value that leaves the process is the
  opaque 12-character `key_id` in logs and rate-limit buckets; its value changes with
  this release (it already changed on every restart). An embedder that pins a fixed
  `salt=` in `build_app` will see its `key_id` values change once.
- **The one-time "no trust material" warning from `verify_receipt` is now exactly-once.**
  A bare module-level flag mutated through `global` is replaced by a lock-guarded
  once-flag. The previous race was benign (at worst a duplicate warning).

### Changed

- The examples (`signed_envelope.py`, `regulator_verify_signature.py`,
  `openfhe_fairness_roundtrip.py`) print and assert `trust_status` / `sha256_valid` /
  `signature_valid` instead of the deprecated `valid` and the boolean `issuer_trusted`.

## 0.1.0 — Phase 3A: `report.v2` trust core

Candidate trust-core implementation of the approved parts of
`docs/TRUST_SPEC.md`. **Not production readiness.** Trust-anchor distribution
(O8), any timestamp authority (O9), shared replay infrastructure and
high-assurance historical acceptance are deliberately not implemented.

### Contract decisions applied after owner review

- **`RECORDED_LOCAL`** is a defined consumption state (never global replay
  protection, exactly-once execution or proof the operation completed). Every
  replay-checked result discloses `replay_durable` (`false` for the in-memory
  cache, which is lost on restart; `true` for the sqlite cache).
- **Retirement boundary is now strict**, like compromise: a timestamp whose
  latest possible time (`genTime + accuracy`) equals `retired_at` is refused,
  as is a signer-asserted `issued_at` equal to it (development only). This
  tightens the earlier candidate, which accepted equality for retirement. A
  valid timestamp still does not establish that trust history is complete (O8).
- **Unix sockets** are refused for the development self-signed option only
  (uvicorn reports no server address for them); normal trusted verification over
  a Unix socket is unaffected. The development option now also requires a known
  loopback peer.
- **`regaudit-fhe verify --trusted-keys`**: omitted is a usage error (`2`);
  supplied, even as an empty value, but unusable is infrastructure failure (`3`).
- `report.v1` is refused under `confidential` / `high-assurance` for now.
- A required timestamp is satisfied only by authenticated evidence.
- **Directly constructed `TrustStore(...)`** is held to the loaders' rules: Ed25519
  keys only and no key under two ids (previously only the loaders checked).
- **Canonical base64 on the `report.v1` path too:** a v1 signature or timestamp
  token that is not canonical base64 (trailing bits, whitespace, stray characters)
  no longer verifies.
- A replay store that fails **while verifying**, outside the development profile,
  is infrastructure failure (`verify` exit `3`, HTTP `503`), not a policy refusal.

### Added

- **`regaudit-fhe.report.v2`** (`envelope_v2`, `AuditEnvelopeV2`, `parse_envelope`,
  `docs`/JSON Schema `envelope.v2`). The signed body carries `issuer`, `key_id`,
  `public_key_fingerprint`, `deployment_id`, `audit_run_id`, optional `audience`
  and optional `model_commitment` / `dataset_commitment`, under a
  **domain-separated** Ed25519 signature. Unknown fields are refused everywhere.
  Timestamps are a list outside the signed body and bind the **sealed digest**
  (signed body + signature + key identity).
- **Strict canonical JSON policy** (`regaudit_fhe.canonical`): duplicate keys,
  `NaN`/`Infinity`, overflowing numbers, BOM, invalid UTF-8, lone surrogates,
  non-string keys, excessive depth and oversized input are refused. `report.v1`
  keeps its original lenient canonical bytes.
- **Shared verification engine** (`VerificationPolicy`, `verify_report`,
  `VerificationResult`): one policy for the library, CLI, HTTP server and
  `build_app()`. Results expose `trust_status`, `accepted`, `integrity_valid`,
  `issuer_trusted`, `key_status`, `chronology`, `signed_not_after`,
  `timestamp_status`, `reasons`, `blocking_reasons`, `replay_scope`,
  `consumption` and `trust_history`. `accepted` is the authoritative decision.
- **Key lifecycle** in a locally provisioned trust store (`entries` form):
  `active` / `retired` / `compromised`, validity bounds, deployment and
  primitive scope, parameter-set pin. One public key may be registered under one
  `key_id` only; keys must be Ed25519.
- **Chronology rules**: retired and compromised keys are accepted historically
  only with authenticated chronology (a caller-pinned `TimestampVerifier` over
  the sealed digest) **and** a fresh, authenticated `TrustHistory`. No mechanism
  in this release authenticates a trust history, so by default these reports are
  refused. An unknown compromise boundary refuses everything the key signed.
- **Local replay detection** (`InMemoryReplayCache`, `SqliteReplayCache`), with
  honest scope labels and `RECORDED_LOCAL`. Fails closed when full or broken
  outside the development profile. See the limits below.
- `regaudit-fhe verify` options: `--allow-self-signed`, `--profile`,
  `--verifier-id`, `--max-age-seconds`, `--replay-db`, `--replay-mode`,
  `--refuse-legacy-v1`.
- `build_app` is documented as a supported embedding entry point and listed in
  `regaudit_fhe.server.__all__`.
- Canonical test vectors with golden values (`tests/vectors/report_v2/`) and
  `scripts/mutation_check_phase3a.py`.

### Changed (breaking, deliberate)

- **`regaudit-fhe verify` exit codes**: `0` accepted, `1` refused by policy
  (including `SELF_SIGNED_ONLY`), `2` invalid input, usage or incompatible options
  (e.g. `--allow-self-signed` with a non-development profile, or a production
  profile without its required options), `3` a specified trust or replay resource
  that is unavailable or unusable. Two behaviours change:
  a consistent self-signed report used to exit `0` and now exits `1`; a
  malformed or empty `--trusted-keys` file used to exit `2` (and a missing path or a directory exited `1`
  with a traceback) and every unusable trust file now exits `3`. Running without `--trusted-keys` and without `--allow-self-signed` is a
  usage error (`2`). `serve` keeps `2` for "refusing to start".
- `regaudit-fhe verify` output gains the authoritative fields above and keeps
  `valid` (now an alias of `accepted`) and `trusted_issuer`.
- **`require_verified_timestamp` now requires a `VERIFIED` timestamp** (an absent
  timestamp no longer satisfies it) and needs a pinned `timestamp_verifier`.
  `report.v1` timestamps cover the body only, so they can never be `VERIFIED`.
- `ServerConfig.tsa_verifier` (Phase 1 candidate, unreleased) is replaced by
  `timestamp_verifier` with the v2 interface.
- `/v1/verify` reads the request body itself: strict JSON, exactly
  `{"envelope": ...}`, the size limit applies to chunked uploads too, 422 for any
  malformed input, and verification runs off the event loop.
- **`valid` is deprecated** on `VerificationOutcome` and `VerificationResult`
  (a `DeprecationWarning`), preserved through the first v2 release, with removal
  deferred to a later, explicitly breaking release.
- A trust store may no longer register the same public key under two `key_id`s,
  and every key must parse as Ed25519. Phase 1 helpers treat any non-`active`
  entry as revoked.
- **Removed/moved names:** `regaudit_fhe.server.PROFILES` now lives in
  `regaudit_fhe.verification` (importing it from `server` raises `ImportError`),
  and the `server.VerifyRequest` model is gone.
- **Stricter `/v1/verify` body:** exactly `{"envelope": ...}`; any extra key is a
  422, and the OpenAPI request model is no longer generated.
- **Non-development profiles are enforced when the app is built.**
  `confidential` and `high-assurance` now require a trust store, `max_age`, a
  persistent replay cache and a replay mode (and `high-assurance` a
  `verifier_id`); a deployment configured with less now fails at `build_app()` /
  startup with `PolicyError` instead of running with weaker checks.
- **`report.v1` is refused under `confidential` and `high-assurance`**
  (`REPLAY_ID_MISSING`): replay checking is mandatory there and a v1 report has no
  `audit_run_id`. (`docs/TRUST_SPEC.md` §7 and §6 can be read differently; see
  Appendix C.2.)
- `TrustStore` is now immutable after construction (its mappings are read-only
  views and `revoked` a `frozenset`), copies what it is given, and refuses a
  direct construction whose `keys`/`revoked`/`parameter_set_pins` disagree with
  its `entries`.
- Development-only self-signed verification now also requires, on every
  request, a loopback TCP server socket **and** a known loopback client (Unix
  sockets are refused for this option), and refuses any forwarding header unless an explicit trusted-proxy policy vouches for it.

### Security hardening found by independent review during this phase

Same key under two ids bypassing a compromised status; non-canonical base64
changing the sealed digest; loose RFC 3339 timestamps; replay-store input
guards; X-Forwarded-For parsing across multiple header lines; IPv4-mapped
loopback; replay retention that could be shorter than report freshness;
chronology reported for unauthenticated issuers; blocking replay I/O on the
event loop; non-finite `--max-age-seconds`; unbounded trust-store and report
files.

### Remaining limitations

- No trust-anchor distribution or anchor-signed bundles (**O8**): an
  *authenticated* `TrustHistory` cannot be produced by this library, so
  historical acceptance of retired/compromised keys is refused unless a caller
  injects one. `high-assurance` never accepts historical keys.
- No timestamp authority or default roots (**O9**); only a caller-pinned
  verifier interface.
- Replay detection is **local** only. `RECORDED_LOCAL` means "recorded in this
  verifier's store at verification time"; it is not coupled to any downstream
  operation and is not a crash-safe exactly-once guarantee. Any caller holding
  `audit:verify` can consume an `audit_run_id` first when `record` mode is on.
  Independent verifiers without a shared store can each accept a report once.
- `report.v2` is produced by the library API only; `regaudit-fhe audit` and
  `/v1/audit/*` still emit `report.v1` signed by an ephemeral key.
- Float formatting follows Python's `repr`; a non-Python verifier needs RFC 8785
  (or byte-identical formatting) before claiming v2 compatibility.
- A header-less local reverse proxy cannot be distinguished from a direct local
  client, so the development self-signed option must not be enabled behind one.
  Under uvicorn a Unix-socket request reports no server address; the development
  option refuses it by decision (normal verification is unaffected).
- `BodySizeLimitMiddleware` still checks `Content-Length` only for the other
  endpoints (only `/v1/verify` now bounds chunked uploads).
- Phase 3A does not address the larger confidential-computation limitations
  (evaluator/decryption-key separation, OpenFHE behavioural verification,
  differential-privacy enforcement).

## 0.1.0 — Phase 1 trust hardening (partly superseded by Phase 3A above)

### Changed (deliberate, security-motivated default changes)

- **`POST /v1/verify` now fails closed.** Without a configured trust store
  (`REGAUDIT_FHE_TRUST_STORE` / `regaudit-fhe serve --trust-store`) it returns
  503 instead of verifying the envelope against its own embedded key. A
  previously accepted self-signed report is now refused by this endpoint. This
  is an intentional correction, not a regression.
- `/v1/verify` responses keep `valid`, `primitive`, `issued_at` and
  `regulations` and add `trust_status`, `integrity_valid` and
  `timestamp_status`. `valid` is true only when `trust_status` is `TRUSTED`.
- A trust store that is configured but missing, unreadable or malformed aborts
  server startup (`TrustStoreError`); it never falls back to self-verification.
- `verify_envelope` / `verify_receipt` verify the signature against the
  *registered* key when trust material is supplied, never the embedded one.
- `VerificationOutcome.issuer_trusted` is now `False` when no trust material
  was supplied (it used to be `True`). `valid` keeps its v1 integrity meaning
  for callers without trust material.
- An attached timestamp with no `tsa_verifier` is reported `UNVERIFIED` and
  `timestamp_valid` is `False` (it used to be `True`).
- `verify_receipt(trusted_keys={})` now fails closed (an empty mapping is trust
  material that trusts nobody) instead of taking the self-signed path.
- `/v1/verify` answers 422 for a malformed envelope body instead of 500.

### Added

- `VerificationOutcome.trust_status` (`TRUSTED` / `SELF_SIGNED_ONLY` /
  `INVALID`), `timestamp_status` (`ABSENT` / `UNVERIFIED` / `VERIFIED` /
  `FAILED`), `revoked`, `pin_ok`.
- `verify_envelope(..., trust_store=, require_verified_timestamp=)` and
  `verify_receipt(..., trust_store=)`; a `TrustStore` passed as `trusted_keys`
  now keeps its revocation set and parameter-set pins.
- `verify_envelope_or_raise(..., require_verified_timestamp=)` and the
  `TimestampUnverified` exception.
- `regaudit-fhe serve --trust-store PATH` and `--allow-self-signed`
  (development only: refused under non-`development` profiles via
  `REGAUDIT_FHE_PROFILE`, and on non-loopback binds; never yields `TRUSTED`).

### Documentation

- `valid` is documented as not a provenance claim; a verified timestamp is
  documented as not proof of non-revocation; the `build_app()` entry-point
  contract is documented. The target design is in `docs/TRUST_SPEC.md`
  (specification only).

### Unchanged

- The v1 canonical signing format (`regaudit-fhe.report.v1`); existing reports
  still parse and verify cryptographically. (Phase 1 added no `report.v2` fields;
  Phase 3A, above, introduces `report.v2` without changing v1.)
- The `timestamp` block remains outside the signed body.

### Remaining trust limitations

- At Phase 1 there was no replay protection, freshness window or audit-run
  binding; Phase 3A adds a freshness window, a signed `audit_run_id` and *local*
  replay detection for `report.v2` only (see above).
- Revocation has no time semantics; `issued_at` is signer-asserted.
- `/v1/audit/*` signs with an ephemeral issuer key, so its envelopes can only
  verify as `SELF_SIGNED_ONLY`.
- `verify_receipt` with a plain `trusted_keys` mapping cannot enforce
  revocation or pins; use a `TrustStore`.
- `--allow-self-signed` bind-host enforcement lives in the `serve` CLI. An app
  from `build_app()` served directly (e.g. `uvicorn` on `0.0.0.0`) is not
  host-checked; it still can never report `TRUSTED`.
- A timestamp with no `tsa_verifier` leaves the trust decision unchanged unless
  `require_verified_timestamp` is set (the server default is off).
