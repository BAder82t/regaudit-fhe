# Server resource limits and parameter-set pin in 0.2.1 and earlier

Published December 2026. Corrected on 2026-12-27: problem 1 also affects the 0.0.x versions.

**Affected:** every version of `regaudit-fhe` before 0.2.2. **Fixed in:** 0.2.2.
Problem 1 affects all of them; of the 0.0.x versions, 0.0.1 and 0.0.8 were tested. Problems 2 to 5
were not tested in 0.0.x. The 0.3.0 release candidates up to candidate 4 are also affected; they were never released.

**What to do:** upgrade to 0.2.2. Upgrade first if other machines can reach your HTTP server, or if your trust store pins a
parameter set.

## Who is exposed

| Problem | You are exposed if | The attacker needs | Severity |
|---|---|---|---|
| 1. Endless request header | you run `regaudit-fhe serve` and clients reach it without a proxy that limits headers | network access, **no API key** | High |
| 2. Uploads that use the whole body budget | you run the server, 0.1.1 to 0.2.1 | network access, **no API key** in the default settings | Medium |
| 3. An invalid audit with very many errors | you run the server | an API key that may run audits | Medium |
| 4. Nested objects in `/v1/verify` | you run the server | an API key that may verify | Medium |
| 5. Parameter-set pin can be bypassed | your trust store pins a parameter set for a key | the private key you pinned it for | Medium |

You are not exposed to problems 1 to 4 if you use only the library or the command line. By default the server listens on `127.0.0.1`, so only
programs on the same machine can reach it. You are not exposed to problem 5 if you set no pin.

## Details

**1. Endless request header.** The server kept reading a request header of any length into memory. One connection that sent 60 MiB in a few
seconds took 2.7 to 3.3 GB of memory. In 0.0.1 and 0.0.8, 20 MiB took about 0.9 GB. That can stop a
server with a memory limit. 0.2.2 closes the connection after 64 KiB.

**2. Uploads that use the whole body budget.** All requests share one limit for body bytes in transit (`REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES`). One
client could hold 32 unfinished uploads, and every other caller got `503` until they ended. On `/v1/audit` this worked without a valid key,
because the key is checked after the body unless `REGAUDIT_FHE_AUTH_BEFORE_BODY=1` is set. In 0.2.2 each key can hold a quarter of the limit,
and all requests without a known key share one such part. 0.1.0 has no such budget.

**3. An invalid audit with very many errors.** The server collected every schema error before it answered. One invalid 1 MiB request took about
2.7 GB of memory and 8 to 26 s, depending on the machine's load. 0.2.2 stops after ten errors.

**4. Nested objects in `/v1/verify`.** Objects inside a body were not counted in the element limit, and bodies were parsed on the thread that answers
all requests. 30 requests of 850 KB delayed every other answer by 11 to 21 s. 0.2.2 counts them and parses outside that thread.

**5. Parameter-set pin.** A pin means: accept this key only with these encryption parameters. The verifier compared the pin with the hash
written in the report, not with the parameters themselves. A signer whose key you enrolled could state the pinned hash, sign other
parameters, for example a smaller ring, and add one extra member to `parameter_set` that turned off the consistency check. The report was
`TRUSTED`, also under the `confidential` and `high-assurance` profiles. 0.2.2 computes the hash from the signed parameters and refuses
the report if it differs or cannot be computed.

## Workarounds, if you cannot upgrade yet

- **Problem 1:** put a reverse proxy in front that limits the total header size, and let nothing else reach the server port.
- **Problem 2:** set `REGAUDIT_FHE_AUTH_BEFORE_BODY=1` (0.2.1 only) so that a key is needed. Let the proxy receive the whole body before it
  forwards the request, and limit the connections per client. nginx buffers request bodies by default.
- **Problems 3 and 4:** give API keys only to callers you trust, and lower `REGAUDIT_FHE_MAX_BODY_BYTES` to what your callers need. This makes the
  effect smaller but does not remove it.
- **Problem 5:** compare `parameter_set` in each report with the parameters you expect, in your own code, and refuse a report that has other
  or additional members. No setting does this for you.

A process or container memory limit with automatic restart limits the damage of problems 1 and 3 to the server itself.

## What this does not mean

- Nobody can forge a signature or use a key you did not enrol.
- Problems 1 to 4 make the server slow or unavailable. They do not change a verdict and do not show anyone's data.
- Problem 5 does not let one signer act as another. Reports that state their real parameters are not affected.

## After upgrading

- To find earlier reports that used problem 5, verify stored reports from pinned keys again with 0.2.2. It answers `PIN_MISMATCH`.
- A client whose headers are larger than 64 KiB is now refused.
- One key that uploads many large bodies at once can now get `503` with `"reason": "ingress_share"`. It should try again later.
- A malformed `/v1/verify` body can get `503` instead of `422` while the server is busy.

## How this was found

An AI-assisted review of the code by the maintainer in December 2026. It was not an audit or an independent review. I know of no use of
these problems against anyone, but I have no view into other people's servers.
