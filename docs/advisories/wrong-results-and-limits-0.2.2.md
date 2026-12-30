# Wrong concordance and fairness results, and security gaps, in 0.2.2 and earlier

Published December 2026.

**Affected:** `regaudit-fhe` 0.2.2 and earlier; see the table for each problem. **Fixed in:** 0.2.3.
The 0.3.0 release candidates up to candidate 5 also have problems 1 to 5. They were never released.

**What to do:**

1. Upgrade to 0.2.3.
2. If you used the concordance audit, compute the results again. **Do not rely on any earlier result.**
3. If you used the fairness audit, check whether a group had no positive labels, or none predicted. Those results are not valid.

## Who is exposed

| Problem | Versions | You are exposed if | The attacker needs | Severity |
|---|---|---|---|---|
| 1. Concordance gives a wrong C-index | 0.0.8 to 0.2.2 | you use the concordance audit | nothing, the result is always affected | High |
| 2. Fairness counts a missing rate as 0 | 0.0.1 to 0.2.2 | a group has no positive labels, or none predicted | nothing, or influence on the data | Medium |
| 3. Clients that do not read block the server | 0.2.2, earlier not tested | other machines can reach `regaudit-fhe serve` | network access, **no API key** | Medium |
| 4. Privacy budget without a limit | 0.0.8 to 0.2.2 | you use `PrivacyAccountant` with a budget or saved state from outside your code | control of those values | Medium |
| 5. Too little Gaussian noise | 0.0.8 to 0.2.2 | you call `gaussian_sigma` with an epsilon above 1 | only the released values | Medium |
| 6. Older functions accept a retired or compromised key | 0.1.0 to 0.2.2 | you pass `TrustStore.as_legacy_dict()` to them | that private key | Medium |
| 7. `verify_envelope` accepts too much | 0.1.0 to 0.2.2 | you use `verify_envelope` or `verify_envelope_or_raise` | a key you enrolled | Low |

I tested every version that was on PyPI and not yanked at the time, and 0.0.8. The other 0.0.x versions were already yanked and were not tested. Since
30 December 2026 all versions before 0.2.3 are yanked.

## Details

**1. Concordance.** The command line, the server and `audit_concordance` used a smooth stand-in for the sign function, which pulls every result
towards 0.5. The documentation called the result an approximation, but quoted far smaller differences than these:

| Data, 100 rows | Correct | Reported |
|---|---|---|
| Perfect ranking | 1.00 | 0.66 |
| Nearly perfect model | 0.99 | 0.67 |
| Good model | 0.74 | 0.58 |
| Random scores | 0.50 | 0.50 |

A good model therefore looked weak, and different models looked alike. If the number of rows was not a power of two, there was a further
error of up to 0.10 in tests with 6 rows. 0.2.3 computes the exact value. The encrypted function still computes the stand-in, and its results now say so.

**2. Fairness.** If a group has no positive labels, its true positive rate does not exist. The code used 0. In one test, equal selection rates gave
an equal-opportunity gap of -1.0 and a reported breach. In another, a model that predicted nobody gave gaps of 0 and no breach, although
nothing was measured. 0.2.3 refuses such data and names the missing rate.

**3. Clients that do not read.** 256 connections that sent many requests and never read the answers used up the connection limit. Every other
caller was refused, health checks included, for at least 20 s. When the clients kept sending, every check failed until the test ended after 55 s. 0.2.3 closes a connection that leaves
an answer unread for 10 s, or has more than 8 requests waiting.

**4. Privacy budget.** A budget of NaN never ran out. A negative starting spend allowed more than the budget: 6 releases instead of 1 in a test. 0.2.3
refuses both. The command line, the server and the verifier do not use this class.

**5. Gaussian noise.** The formula is valid only for an epsilon up to 1, but was used for all values. At epsilon 20 and delta 1e-9 the real delta was 155 times
the stated one. At epsilon 10 and delta 1e-5 it was 2.3 times. 0.2.3 adds enough noise. The command line, the server and the verifier do not use this function.

**6. Older functions and key status.** `as_legacy_dict()` returned all keys without their status. `verify_receipt` and the other older functions that take
this mapping then accepted reports signed with a compromised, revoked or retired key. The mapping also dropped parameter-set pins. In 0.2.3 the mapping leaves out those keys, and keys
with a parameter-set pin.

**7. `verify_envelope`.** It answered `TRUSTED` in three cases where it should refuse: a required timestamp was missing, the audit name was not one of
the six audits, or a report dated in the future came from a key that was not valid yet. 0.2.3 refuses all three.

## Workarounds, if you cannot upgrade yet

- **Problem 1:** call `regaudit_fhe.c_index_oracle(risk, time, event).c_index` in Python. It is exact, except that it leaves out pairs where an event
  and a censoring have the same time.
- **Problem 2:** before the audit, check that each group has at least one positive label and one positive prediction.
- **Problem 3:** put a reverse proxy in front that limits the connections per client, and let nothing else reach the server port. By default the server
  listens on `127.0.0.1` only.
- **Problem 4:** check that the budget and the starting spend are finite and not negative.
- **Problem 5:** use an epsilon of at most 1 for each release.
- **Problems 6 and 7:** pass the trust store itself, `trust_store=...`, not the mapping. For problem 7, also check in your own code that the timestamp is
  present, the audit name is one you expect and the date is not in the future.

## What this does not mean

- Nobody can forge a signature or use a key you did not enrol.
- A valid signature on an earlier report still shows who signed it and that it was not changed. It does not make the number correct.
- The other four audits do not have problems 1 and 2.

## Still open in 0.2.3

I plan to fix these in 0.3.0, except where the table says otherwise. I know of no way to forge a report with any of them.

| Problem | What you can do |
|---|---|
| `verify()` and `verify_trusted()` accept a `report.v1` with an unknown audit name from an enrolled key | List the allowed audits for each key in the trust store (`primitives`) |
| They also accept a changed `signature_alg` text. The signature is still checked as Ed25519 | Do not use that text for decisions |
| In the default profile they accept a report dated in the future, also from a key that is not valid yet | Refuse future dates in your own code, or enrol a key only when its validity starts |
| `verify()` called with Python objects: `audience` given as text also matches part of a name, and malformed or deeply shared objects can raise an error or take seconds | Pass JSON text, not objects |
| Python 3.14 accepts the time `24:00:00`, other versions refuse it. An impossible offset such as `+00:99` is accepted | Do not mix Python versions between verifiers |
| One report can call your timestamp verifier thousands of times | Set a time limit in your verifier |
| Log lines can be very long and contain addresses and control characters chosen by the caller. Error texts can be very long | Limit and clean log lines before you show or store them |
| With a raised body limit, one large request can take many seconds | Keep `REGAUDIT_FHE_MAX_BODY_BYTES` at its default |
| One enrolled key can fill the replay store | Enrol only keys you trust, and watch the size of the store |
| In the default `development` profile, `REGAUDIT_FHE_REPLAY_DB` without `REGAUDIT_FHE_REPLAY_MODE` leaves replay checks off without a warning. The strict profiles refuse to start | Always set both |
| If the verifier's clock jumps ahead, the replay store deletes records that are still needed. 0.3.0 only documents this | Keep the clock synchronised |
| With `REGAUDIT_FHE_DEV_MODE=1`, a web page open on the same machine can send requests to the server | Do not browse the web while it runs |
| Two input commitments can have the same name; a trust store path that is a named pipe blocks forever. 0.3.0 only documents this | Refuse duplicate names; use regular files |

## After upgrading

- Concordance results have a new member, `estimator`. Copies of `concordance.output.schema.json` from older versions refuse it, so update yours.
- Verifying an earlier concordance report gives the extra code `CONCORDANCE_NOT_EXACT`. The verdict does not change.
- Fairness data with a missing rate now ends with exit code 2 or HTTP 422. In Python, `on_undefined="indeterminate"` returns `None` for
  that rate instead.
- Reports signed with a retired key are no longer accepted through `as_legacy_dict()`.
- The encrypted functions refuse input that the plaintext ones refuse, such as labels other than 0 and 1. Drift refuses a histogram with
  negative values or only zeros.

## How this was found

An AI-assisted review of the code by the maintainer in December 2026. It was not an audit or an independent review. I know of no use of
these problems against anyone, but I have no view into other people's systems.
