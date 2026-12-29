# Upgrading to the next security release

AI-assisted engineering notes. **Published v0.2.1 does not have these changes, including the storage refusals, so do not assume it is protected.** 0.2.2 and 0.2.3 do not have them either, and the mitigations are in [the advisories](advisories/). This describes the experimental code from pull request #65, which is not independently security-qualified. v0.3.0 is unreleased and subject to security acceptance.

**Two things stop working until you act, and both fail loudly, before any report is read.**

| What you have | What happens after upgrading | What to do |
| --- | --- | --- |
| A bare `{key_id: PEM}` or `{"keys": ...}` trust store, under `confidential`, `high-assurance` or `secure-v1` | The policy is refused: `regaudit-fhe verify` exits 2, `serve` does not start, the library raises `PolicyError` | [Build a new store with `trust add`](#1-a-trust-store-without-issuers). `trust migrate` does not satisfy these profiles |
| A replay file written by a published version | It is refused: `verify` exits 3, `serve` does not start, the library raises `LegacyReplayFile` | [Migrate the replay file](#2-a-replay-file-from-a-published-version) |

Under `development`, a trust store without issuers keeps working and each result says `ISSUER_UNBOUND`.

Why: with a store that states no issuer, any enrolled key could sign under any issuer name and get `TRUSTED` with `issuer_trusted`
true, however few keys it held ([advisory](advisories/issuer-attribution-0.2.1.md)). A replay file does not record the policy that wrote
it, so raising `max_age`, sharing a file between settings, or leaving `max_age` out could accept one report twice
([advisory](advisories/replay-limitations-0.2.1.md)).

Before either migration: stop the verifiers using the file, and keep a copy of it somewhere only you can write.

## 1. A trust store without issuers

**On a strict profile, build a new store with `trust add`.** For each key, get the fingerprint from the issuer over a channel you trust, not from the old store:

```bash
# one public key file per key, in PEM, then:
regaudit-fhe trust add --store new.json --key-id KEY_ID --issuer ISSUER \
    --public-key KEY_ID.pub --fingerprint FINGERPRINT_THE_ISSUER_GAVE_YOU
regaudit-fhe trust status --store new.json
regaudit-fhe verify -i a_report_you_trust.json --trusted-keys new.json --profile confidential ...
```

Copy each name exactly from the `issuer` field of reports you already trust, since the comparison is byte for byte. Check a sample of reports before you switch, and keep the old store. One key
has one issuer: reports a key signed under an earlier name get `ISSUER_MISMATCH`, since a rename cannot be told from a substitution. A key flagged `revoked` in the old store must not be
carried over as active: mark it with `trust revoke` after adding it.

**`trust add` durability.** Exit 3 with `NOT confirmed durable` means the key is in the store but syncing it failed. It is not a success: run the same `trust add` again (an identical repeat is safe and syncs again) or `trust status`. A repeat of an identical add now exits 0 with `already_enrolled: true` instead of 2. See [STORAGE_PLATFORM_NOTES.md](STORAGE_PLATFORM_NOTES.md#write-outcomes-and-recovery).

**`trust add` is normal enrollment, not an authenticated one.** No authenticated enrollment exists yet. It checks the key against the fingerprint you supply, and the result's `issuer_binding` is
`store_entry`, meaning the name was compared with what your store states. Your store is a local file. Whether this should be enough for a strict profile is an open question for the maintainer.

**`trust migrate` is for `development` and the lenient paths.** Every strict profile refuses what it writes (`ISSUER_ENROLLMENT_UNAUTHENTICATED`), because `--issuer` is your statement as a local
operator and not proof that a key belongs to that issuer.

```bash
regaudit-fhe trust migrate --source old.json --target new.json --issuer KEY_ID=ISSUER --dry-run
regaudit-fhe trust migrate --source old.json --target new.json --issuer KEY_ID=ISSUER
```

Repeat `--issuer` for every key: nothing is inferred. A flat `revoked` key becomes `compromised` with an unknown boundary, and it stays refused. The output says `issuer_binding: operator-declared`, `authenticated_binding: false`,
and `development` results carry `ISSUER_OPERATOR_DECLARED`.

**The store records this, on each entry, as `issuer_source: operator-declared`.** The record goes with the store through a copy or a move. Deliberately deleting it from the file is an edit of local state that nothing can detect, and
it does not make the names any better established.

**Published versions refuse a migrated store.** 0.1.0, 0.1.1, 0.2.0 and 0.2.1 do not know that member, so `TrustStore.from_json` raises and `regaudit-fhe verify` exits 3. That fails closed. **Keep the source store: `trust migrate` leaves it unchanged, and it is
the way back** to an older verifier.

### Permissions on the trust store

Under `confidential`, `high-assurance`, and `secure-v1` a trust store file that another account owns or can write is refused, directly or through a directory above it. A symlink or a file with a second name is also refused. `verify` will exit with 3 and `serve` will not start. A file that is owned by root is fine as well as `0600`, `0640`, and `0644`. `0660` is refused. Nothing changes the mode for you. `trust add`, `trust retire`, `trust revoke`, and `trust scope` keep the mode of a store file. A file that another account could have changed is refused. See [DEPLOYMENT.md](DEPLOYMENT.md#where-the-trust-store-can-live).

### Names that are refused

Everywhere a name is enrolled, loaded or migrated, and in every profile, an issuer may not be empty, have leading or trailing whitespace, contain
whitespace other than an ordinary space, contain a control, zero-width, bidi or other invisible character, or consist only of combining marks or blank characters. **An existing `entries` store holding such
a name no longer loads**: `verify` exits 3 and `serve` does not start. Nothing is normalised for you, because that could turn one issuer into
another. Correct the name in the store only if it is what the key's reports actually carry; a report signed under the old name needs a new key. Names such
as `Acme Bank Ltd` and `Banque Générale` are fine.

## 2. A replay file from a published version

```bash
regaudit-fhe replay status --db replay.db
regaudit-fhe replay migrate --db replay.db --previous-max-age-seconds 86400   # the largest max_age this file ever served
regaudit-fhe replay migrate --db replay.db --previous-policy-unknown          # you do not know
```

State the largest `max_age` the file ever served, or say you do not know. If you do not know, every report issued up to the migration is refused from
then on (`REPLAY_HISTORY_UNKNOWN`), since it may have been recorded and purged. The stated value becomes a floor, and a larger setting is not honoured
on that file. The original stays at `replay.db.pre-migration`. Do not point a verifier at a new empty file to avoid this: a new file remembers nothing.

Full details are in [DEPLOYMENT.md](DEPLOYMENT.md#upgrading-with-an-existing-replay-file). After migrating, give each `max_age` its own replay file and always pass
`max_age`: two settings on one file are held to the smaller one.

### Permissions on the replay file

Under `confidential`, `high-assurance`, and `secure-v1`, a replay file that another account can change will be refused. Also, one that belongs to another account will be refused. A symlink will be refused. A file with a second name will be refused. A file in a directory where group or others can write will be refused. `verify` will exit 3 and `serve` will not start. Nothing will be changed for you. Fix the mode or move the file yourself. This includes a file that keeps a group-writable mode through `replay migrate`, which only warns about it. New files are now `0600` in all profiles where they were `0644`. A second account can no longer read a new file. A read-only verifier running under a different account than the one that writes the file is refused in strict profiles. `development` will accept all these but `replay_durable` would be `false` for an unsafe file. More details and limits are in [DEPLOYMENT.md](DEPLOYMENT.md#where-the-replay-file-can-live).

## 3. Optional: the `secure-v1` profile

A new, versioned profile: `confidential` with **a fixed 24 hour trust-history window**, the same on a new store, an existing store and with no store state. `trust_history_max_age` cannot be set, larger or
smaller: anything but 24 hours is refused when the policy is built. A history older than 24 hours is never fresh. What a shorter setting already refused on a store stays refused after a move to this
profile. It changes nothing about the existing profiles.

A subclass of `TrustStore` is refused under `confidential`, `high-assurance` and `secure-v1`.

## 4. Signing a parameter set for the encrypted path (B-12)

Only for producers that sign an encrypted-path `parameter_set` with the `[fhe]` extra. The CLI, the server and the default
`envelope(...)` path sign `plaintext` and are not affected. A verifier is not affected either: no verdict reads `security_bits`.

0.3.0 signs only what the backend can show, so these now fail, loudly, before anything is signed:

| What you did | What happens in 0.3.0 | What to do |
| --- | --- | --- |
| `CKKSParams(security_level="HEStd_192_classic")` or `"HEStd_256_classic"` | `ParameterValidationError`. TenSEAL builds every context at SEAL's default 128-bit level, so the claim could not be enforced | Use `HEStd_128_classic` |
| `CKKSParams(ring_dim=65536)` or larger | `ParameterValidationError`. SEAL has no table entry there and refuses to build the context | Use 16384 or 32768 |
| A chain with a prime of more than 60 bits, or too many primes of a size the ring cannot supply | `ParameterValidationError`. SEAL refuses these | Use sizes SEAL accepts |
| `CKKSParams(...).to_envelope_parameter_set()` where TenSEAL is not installed, or the backend cannot be shown to enforce the level | `regaudit_fhe.fhe.BackendUnverified`, nothing is signed | Sign on a host with `regaudit-fhe[fhe]` installed |
| `parameter_set_from_ckks_context(ctx, security_bits=192)` or `256` | `ValueError`. The backend enforces 128 | Leave `security_bits` out, or pass 128 |
| `parameter_set_from_ckks_context(obj)` where `obj` is not a TenSEAL CKKS context, or `multiplicative_depth` is more than the chain carries | `BackendUnverified` or `ValueError` | Pass the context itself, or the `CKKSContext` from `build_d6_context` |
| `parameter_set_from_openfhe_context(ctx)` where `ctx.cc` has no `GetRingDimension()` | `BackendUnverified` | See below |

**What stays the same.** `CKKSParams().to_envelope_parameter_set()` and the default `build_d6_context()` signed through
`parameter_set_from_ckks_context` produce the same fields and the same `parameter_set_hash` as before.

**What changes in a signed value.** A context built with a chain other than the default used to be signed with the default chain. It now
signs its real chain, so its `parameter_set_hash` changes. `CKKSParams()` built through `build_d6_context_from_params` is one of these: it
signed a 9-prime chain for an 8-prime context. A `parameter_set_pin` on the old hash was pinning a value that was not true, and **the verifier
never accepts it after a mismatch**: a report with the new hash is `INVALID` with `PIN_MISMATCH`, exit 1, until the pin is re-established as below.

### Re-establishing a `parameter_set_pin` (verifier side)

A pin is one SHA-256 hash per key. There is no command to set one: it is the `parameter_set_pin` member of an entry in an `entries` trust store
(or the `parameter_set_pins` mapping of the legacy form, which the strict profiles refuse). Nothing re-pins by itself, and nothing falls back to the old value.

1. **List the pins you have.** For an `entries` store:
   `python3 -c "import json,sys; d=json.load(open(sys.argv[1])); print({k: v['parameter_set_pin'] for k, v in d.get('entries', {}).items() if v.get('parameter_set_pin')}, d.get('parameter_set_pins', {}))" TRUST.json`
   Only keys listed here can be affected. A key with no pin accepts any parameter set from that signer, which is the reason not to remove a pin (step 5).
2. **Find the affected ones.** After a producer upgrades, verify one of its new reports with the current store:
   `regaudit-fhe verify --input NEW_REPORT.json --trusted-keys TRUST.json`.
   `INVALID` with the reason `PIN_MISMATCH` marks that key's pin as affected. The output's `parameter_set_hash` is the hash the report carries.
   A producer is affected if it signs through `parameter_set_from_ckks_context` with a chain other than the default, through `CKKSParams`
   and `build_d6_context_from_params`, or through `parameter_set_from_openfhe_context`. The hash also contains `backend_version` (the TenSEAL version
   on the producer host), so it changes with that version too.
3. **Validate the parameters before you trust the hash.** Do not copy a hash from a report just because it arrived. Read that report's
   `parameter_set` block and check each field against what the producer is supposed to run: `backend`, `poly_modulus_degree`, `coeff_mod_bit_sizes`
   (the real chain), `security_bits` (a declaration, 128 at most for the TenSEAL backend), `multiplicative_depth`, `scaling_factor_bits`,
   `backend_version` and `library_version`. Better, have the producer's administrator compute the hash on the producer host from the intended
   parameters (`CKKSParams(...).to_envelope_parameter_set().hash()`, or `parameter_set_from_ckks_context(ctx).hash()` for the context in use) and
   confirm it equals the report's `parameter_set_hash`, through a channel that is not the report.
4. **Re-pin on a copy, then swap.** Copy the store. In the copy, set that entry's `parameter_set_pin` to the validated hash and change nothing else. Check
   it loads (`regaudit-fhe trust status --store COPY.json`). Verify one report with the new hash (it must be `TRUSTED`) and one with any other hash
   (it must be `PIN_MISMATCH`). Then replace the store with the copy and keep the old file. Keep the owner and permissions of the store:
   the strict profiles refuse a store that another account can write.
5. **Never clear the pin to make the mismatch go away.** Without a pin the key is accepted for any parameter set, so the check is gone and nothing says so.
6. **A pin holds one hash.** Reports signed before the producer upgraded carry the old hash and are `PIN_MISMATCH` against the new pin, and the reverse. If both
   must be accepted for a while, enrol the upgraded producer under a new `key_id` with its own pin and leave the old key and its pin alone.

Demonstrated with the CLI on TenSEAL 0.3.18 (`CKKSParams()` through `build_d6_context_from_params`): old pin and an old-hash report is `TRUSTED`; old pin and a new-hash report is
`INVALID` with `PIN_MISMATCH`; no pin accepts it, which is why step 5; the new pin and a new-hash report is `TRUSTED`; the new pin and an old-hash report is `PIN_MISMATCH`.
`tests/test_ckks_producer_claims.py` pins the same behaviour.

**OpenFHE.** `parameter_set_from_openfhe_context` now reads the ring dimension from the context where it used to sign twice the batch size, and
refuses any level but the 128 the builder requests. This has **not** been run against a real OpenFHE: the call name and OpenFHE's enforcement of
the level are only exercised against stand-ins here. The chain is still signed empty.

**Reports already signed.** They verify as before. A `192`, a `256`, a fixed-default chain or a doubled batch size in an old report cannot be told
from a correct value by looking at it. Treat `security_bits` as a declaration ([REPORT_FORMAT.md](REPORT_FORMAT.md#what-parameter_set-and-security_bits-mean)).

## Plain reports state `security_bits: 0` and no regulation labels

A report on plain data used to sign `security_bits: 128` and the
default regulation labels. It now signs `0` and an empty list. Verification reads neither, so older and newer reports verify as before.

- **You validate reports with a copy of our JSON Schemas:** take the current files. The older ones refuse `0`.
- **You pin a parameter set hash for a key that signs plain reports:** the hash changes, so new reports get `PIN_MISMATCH` until you update the pin.
- **You pass `ParameterSet(security_bits=...)` for the `plaintext` backend:** signing now raises `ValueError`. Leave it out. You can still build
  such a set to recompute the hash of an older report.
- **You copy a plaintext set to another backend** with `dataclasses.replace`: state `security_bits` too, or signing raises `ValueError`.
- **You want the regulation labels:** pass `regulations=`, for example `REGULATION_MAP["fairness"]`.

## Slow request bodies get `408 BODY_TOO_SLOW`

0.3.0 refuses a request body that is not sent fast enough. A body gets 20 seconds and each 500 bytes sent adds one second. A body that falls behind
gets a `408` with `"code": "BODY_TOO_SLOW"`. In 0.2 only the idle timeout or request timeout would cut off a body that is behind. A client sending at
500 bytes per second is not affected by this check, but the request timeout still applies. If you have clients with very slow links you can raise
`REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S`, lower `REGAUDIT_FHE_BODY_MIN_RATE`, or set it to `0` to turn this check off.

## `/v1/audit` checks the token before it reads the body

0.3.0 authenticates a `/v1/audit` caller before it reads the body. A client that sends no token or a token without `audit:run` now gets a `401` or
`403` response even if its body is malformed, stalls, or is over the limit without a `Content-Length`. In 0.2 this client got a `422`, `408` or `413`
response, or `503` while the body budget was used up. A client with a valid token does not see any changes. A client that is refused while it is still sending a large body can get a broken pipe or a
reset, so it should read the answer even when its write fails. To keep the order used in 0.2 set `REGAUDIT_FHE_AUTH_BEFORE_BODY=0`.

The variable now only takes the values `0` or `1`. Before, a value such as `true` or `yes` would be considered off. The server now refuses to start if
given such a value.

## `verify --strict` is now a usage error

`regaudit-fhe verify --strict` used to be accepted and ignored: it selected no profile and changed no verdict. It now exits 2 with a message that names `--profile <name>` and lists the valid profile names (`development`, `confidential`, `high-assurance`, `secure-v1`). It prints no verdict, and it does not select a profile; it will not become an alias for one.

- If a script passes `--strict` and relied on it for assurance, it never had any. Remove the flag and choose a profile with `--profile`. Stricter profiles require a trust store that states issuers, `--max-age-seconds` and the replay options (and `--verifier-id` for `high-assurance`).
- If you only want the same behaviour as before, remove `--strict`: verdicts and exit codes for the remaining options are unchanged.

Two related changes in `verify`: `--replay-db` with replay mode `off` (explicit or the default) now exits 2, because replay protection would be disabled; add `--replay-mode check` or `--replay-mode record`, or drop `--replay-db`. And the profile in effect is stated on stderr when you pass `--profile` or when stderr is a terminal.

## `verify_receipt`

It returns a bare bool, and that bool is not an issuer-attribution or revocation result. When tenant identity matters, use `verify_trusted` with an `entries` store
under a policy that refuses a store without issuers.
