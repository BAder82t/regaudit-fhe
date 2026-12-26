# Deployment guide

This document covers the **HTTP audit server** shipped under the
``[server]`` extra of `regaudit-fhe`. For the underlying library and
its threat model, see [README.md](../README.md), [LICENSING.md](../LICENSING.md),
[COMPLIANCE.md](../COMPLIANCE.md), and [docs/THREAT_MODEL.md](THREAT_MODEL.md).

> **PRIVACY-BOUNDARY WARNING.** The HTTP server is a thin reference
> deployment. By itself it is **not a privacy boundary**. The server
> computes in plaintext. Its `/v1/audit/*` routes call the plaintext
> functions and sign with an ephemeral key (self-signed `report.v1`), unless you
> [configure a signing key](#signing-with-a-real-key). It
> does not encrypt, hold a CKKS key or run the encrypted functions, and no
> encrypted path exists in the server. Anything sent to it is visible to the
> host. Terminate TLS at the ingress and apply the controls listed below.
> Read [docs/THREAT_MODEL.md](THREAT_MODEL.md) before exposing the
> server to untrusted clients.

---

## Install

```bash
pip install "regaudit-fhe[server]"
```

or, with the TenSEAL backend importable for library use (the server does not call it):

```bash
pip install "regaudit-fhe[server,fhe]"
```

The `[server]` extra pulls FastAPI, uvicorn, and pydantic. The `[fhe]`
extra pulls TenSEAL.

---

## Configuration

All configuration is supplied via environment variables.

| Variable                              | Default       | Meaning                                                                 |
| ------------------------------------- | ------------- | ----------------------------------------------------------------------- |
| `REGAUDIT_FHE_API_KEYS`               | (empty)       | `<key>:<scope1,scope2>;<key>:<scope>` — bearer-token allow-list.        |
| `REGAUDIT_FHE_DEV_MODE`               | `0`           | `1` disables auth. Use only on a development workstation.               |
| `REGAUDIT_FHE_MAX_BODY_BYTES`         | `1048576`     | HTTP body size limit (1 MiB default). `/v1/verify` never accepts more than 4 MiB. |
| `REGAUDIT_FHE_RATE_LIMIT_PER_MIN`     | `60`          | Per-key tokens-per-minute for the in-process token bucket.              |
| `REGAUDIT_FHE_REQUEST_TIMEOUT_S`      | `30`          | Per-request timeout. Exceeding returns 504 and cancels the request (see "Resource bounds"). |
| `REGAUDIT_FHE_CORS_ORIGINS`           | (empty)       | Comma-separated CORS allow-list. Empty = no cross-origin response.      |
| `REGAUDIT_FHE_TRUST_STORE`            | (empty)       | Path to a `TrustStore` JSON. **Required for `/v1/verify`.** A missing, unreadable or malformed file aborts startup. |
| `REGAUDIT_FHE_ALLOW_SELF_SIGNED`      | `0`           | `1` (or `serve --allow-self-signed`) lets `/v1/verify` answer `SELF_SIGNED_ONLY` when no trust store is set. Development only: refused under non-development profiles and on non-loopback binds; never yields `TRUSTED`. |
| `REGAUDIT_FHE_PROFILE`                | `development` | `development`, `confidential`, `high-assurance` or `secure-v1`. Anything else aborts startup. |
| `REGAUDIT_FHE_VERIFIER_ID`            | (empty)       | This verifier's audience identifier (required for `high-assurance`). |
| `REGAUDIT_FHE_MAX_AGE_S`              | (empty)       | Refuse reports older than this many seconds. Must be positive and finite; required outside development. |
| `REGAUDIT_FHE_REPLAY_DB`              | (empty)       | sqlite path for the **local** persistent replay cache. The server does not start if this is set and `REGAUDIT_FHE_REPLAY_MODE` is `off`. |
| `REGAUDIT_FHE_REPLAY_MODE`            | `off`         | `off`, `check` (look up only) or `record` (record at verification time). Required, with a persistent cache, outside development. |
| `REGAUDIT_FHE_TRUSTED_PROXIES`        | (empty)       | IPs/CIDRs allowed to vouch for a forwarded client. Used only by the development self-signed exposure check. |
| `REGAUDIT_FHE_MAX_ARRAY_ELEMENTS`     | `131072`      | Longest JSON array (and member count of any object) `/v1/audit` accepts. Over it: 413 `INPUT_LIMIT_EXCEEDED`. |
| `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS`     | `524288`      | Sum of all array lengths in one `/v1/audit` payload, and separately the number of objects. |
| `REGAUDIT_FHE_MAX_JSON_DEPTH`         | `4`           | Deepest JSON nesting `/v1/audit` accepts (the deepest valid input is depth 3; minimum setting 3). |
| `REGAUDIT_FHE_MAX_CONCURRENT_AUDITS`  | `2`           | Audits computed at the same time (dedicated worker threads).            |
| `REGAUDIT_FHE_MAX_QUEUED_AUDITS`      | `4`           | Audits allowed to wait for a free slot (also the verify queue). Beyond it: 503 at once. |
| `REGAUDIT_FHE_QUEUE_WAIT_S`           | `5`           | Longest wait for a slot before a 503 `queue_wait_timeout`.              |
| `REGAUDIT_FHE_MAX_CONCURRENT_VERIFIES`| `4`           | Verifications computed at the same time.                                |
| `REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S`    | `10`          | Longest gap between two chunks of a request body (also before the first). A stalled body gets `408` (`code: BODY_TIMEOUT`) and releases its in-flight budget. `0` disables. |
| `REGAUDIT_FHE_BODY_MIN_RATE`          | `500`         | Minimum body rate in bytes per second once the grace period below has passed. A body that falls behind gets `408` (`code: BODY_TOO_SLOW`) and releases its in-flight budget. `0` disables. |
| `REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S`  | `20`          | Seconds a body gets before the minimum rate applies; every byte received adds `1 / REGAUDIT_FHE_BODY_MIN_RATE` seconds (Apache `mod_reqtimeout` `body=20,MinRate=500`). Must be above `0` while a rate is set. |
| `REGAUDIT_FHE_AUTH_BEFORE_BODY`       | `1`           | `1` authenticates `/v1/audit` callers before the body is read and parsed; `0` keeps the 0.2 order, in which the body is read and parsed first. Any other value is refused at startup (see "Authentication order"). |
| `REGAUDIT_FHE_VERIFY_MAX_JSON_DEPTH`  | `16`          | Deepest nesting `/v1/verify` accepts (the `{"envelope": ...}` wrapper is depth 1; a genuine envelope is depth 4 or less). Minimum 8. |
| `REGAUDIT_FHE_VERIFY_MAX_ELEMENTS`    | `65536`       | Longest array / widest object, total array elements, and number of objects, in a `/v1/verify` body (a genuine envelope has fewer than 20 members per container). Minimum 1024. |
| `REGAUDIT_FHE_HEADER_TIMEOUT_S`       | `10`          | `serve` only. Close a connection that has not finished its request headers in this time. `0` disables. Request line and headers over 64 KiB always close the connection. So does a client that does not read its answer for 10 seconds. |
| `REGAUDIT_FHE_TIMEOUT_KEEP_ALIVE_S`   | `5`           | `serve` only. Idle keep-alive timeout.                                  |
| `REGAUDIT_FHE_LIMIT_CONCURRENCY`      | `256`         | `serve` only. uvicorn `--limit-concurrency`: connections/tasks beyond it get an immediate 503. `0` disables. |
| `REGAUDIT_FHE_TIMEOUT_GRACEFUL_SHUTDOWN_S` | `20`     | `serve` only. Seconds to let in-flight requests finish on shutdown. `0` waits forever. |
| `REGAUDIT_FHE_SWITCH_INTERVAL_S`      | `0.001`       | `serve` only. Interpreter thread switch interval (default CPython: 0.005). `0` leaves it unchanged. |

### Scopes

The server enforces five scopes:

| Scope            | Grants                                            |
| ---------------- | ------------------------------------------------- |
| `audit:run`      | `POST /v1/audit/<primitive>`                      |
| `audit:verify`   | `POST /v1/verify`                                 |
| `audit:read`     | `GET /v1/schemas`, `GET /v1/schemas/<name>`       |
| `admin`          | All of the above.                                 |
| `audit:sign`     | With `audit:run`: reports signed with the configured key. **Not part of `admin`.** See [Signing with a real key](#signing-with-a-real-key). |

Encode them in `REGAUDIT_FHE_API_KEYS` per key, e.g.::

    REGAUDIT_FHE_API_KEYS="kRunnerAbcXyz:audit:run,audit:read;kVerifierMno:audit:verify"

> Treat API keys as long-lived secrets. Rotate quarterly. Inject through
> a secret manager (Kubernetes Secret, AWS Secrets Manager, Vault); do
> not bake into images.

---

## Endpoints

| Method | Path                              | Auth          | Purpose                                          |
| ------ | --------------------------------- | ------------- | ------------------------------------------------ |
| GET    | `/healthz`                        | none          | Liveness probe — process is alive.              |
| GET    | `/readyz`                         | none          | Readiness probe + privacy-boundary warning. **200** when ready, **503** (same JSON body, `ready: false`) when the schema bundle cannot be loaded. |
| GET    | `/version`                        | none          | Library + Python + TenSEAL versions.            |
| GET    | `/v1/schemas`                     | `audit:read`  | List bundled JSON Schemas.                      |
| GET    | `/v1/schemas/{name}`              | `audit:read`  | Fetch a specific schema.                        |
| POST   | `/v1/audit/{primitive}`           | `audit:run`   | Run an audit primitive on the plaintext path; returns a `report.v1` signed with an ephemeral key, or a `report.v2` when a signing key is configured (then `audit:sign` is needed too). Refusals: `413` (body or input limit), `422`, `429` (per-key rate), `503` (`SERVER_BUSY`, with `Retry-After`; `SIGNER_UNAVAILABLE`), `504` (timeout). See "Resource bounds". |
| POST   | `/v1/verify`                      | `audit:verify`| Verify a signed envelope against the trust store. Returns 503 if none is configured (unless the development-only self-signed check is enabled, which can never accept a report) or if the replay store is unavailable outside development. |

`/v1/verify` fails closed: with no trust store it returns **503** rather
than a verdict. Its response keeps `valid`, `primitive`, `issued_at` and
`regulations`, and adds `trust_status` (`TRUSTED`, `SELF_SIGNED_ONLY` or
`INVALID`), `integrity_valid` and `timestamp_status`. `valid` is true only
when `trust_status` is `TRUSTED`. Note that `/v1/audit/{primitive}` signs
with an ephemeral issuer key, so envelopes it produces can only ever be
`SELF_SIGNED_ONLY` unless a [signing key](#signing-with-a-real-key) is configured.

**Entry points.** `regaudit-fhe serve` is the usual way to run the server and
`build_app()` is a supported embedding entry point (it is in
`regaudit_fhe.server.__all__`). The security checks do not depend on the CLI:
`build_app()` validates the verification policy at build time, `/v1/verify`
fails closed without a trust store, and the development self-signed check
re-verifies on **every request** that the profile is `development`, that the
server socket is a loopback TCP address, that the peer is known and loopback, and that no forwarding header is present unless a trusted-proxy policy
vouches for it. Only the *startup* bind-host check remains CLI-only, since only
the CLI knows its bind address. Limits: a header-less local reverse proxy cannot
be told apart from a direct local client (do not enable the development option
behind one). Unix sockets (for which uvicorn reports no server address) are refused
for the development option only; normal trusted verification over a Unix socket is
unaffected.

**Replay detection is local.** `record` mode marks a report as seen in this
verifier's store when it is verified. It is not coupled to any downstream
operation, it is not a crash-safe exactly-once guarantee, and independent
verifiers that do not share a store can each accept the same report once. With
`record` mode on, any caller holding the `audit:verify` scope who has a valid
report can consume its `audit_run_id` before the intended relying party does.
`check` mode only looks up and never records. A stateless verification response
reports `consumption: NOT_CHECKED`. Every replay-checked response also reports
`replay_durable` (`false` for the in-memory cache, whose records are lost when the
process exits, and, in the unreleased 0.3.0 source only, for a sqlite file that fails the storage check below).

Every request gets an `X-Request-Id`. A supplied value is echoed if it has 1 to 128
characters from `A-Z a-z 0-9 . _ : / + = @ -`; otherwise the server generates one.
Every response carries the same value.

---

## Signing with a real key

By default each `/v1/audit` report is signed with a throwaway key, so no verifier can trust it. With the settings below the
server signs with a key that verifiers have enrolled, and returns `report.v2`.

> **The server signs whatever an authorised caller sends.** The report shows that this key issued the result. It does not show
> that the inputs were real. Give the `audit:sign` scope only to systems you would trust with the key itself.

| Variable | Meaning |
| --- | --- |
| `REGAUDIT_FHE_SIGNING_KEY` | Private Ed25519 key file (PEM), for example from `regaudit-fhe keygen` |
| `REGAUDIT_FHE_SIGNING_KEY_ID` | Key ID, as verifiers enrol it |
| `REGAUDIT_FHE_SIGNING_ISSUER` | Issuer name, as verifiers enrol it |
| `REGAUDIT_FHE_SIGNING_DEPLOYMENT_ID` | Deployment stated in every report |
| `REGAUDIT_FHE_SIGNING_KEY_PASSPHRASE_FILE` | File with the passphrase, if the key is encrypted |
| `REGAUDIT_FHE_SIGNING_AUDIENCE` | Optional. Comma-separated verifier names, put in every report. A `high-assurance` verifier needs its own name here |

The first four go together. The passphrase is read from a file only, because other tools can often read a server's environment.

**Permission.** With a key configured, `/v1/audit/*` needs both `audit:run` and `audit:sign`. A caller without both gets `403`,
never a throwaway report. **`admin` does not include `audit:sign`**: grant it by name.

**The server refuses to start** if a setting is missing, the key or passphrase cannot be used, `REGAUDIT_FHE_DEV_MODE=1` is set, or
no API key has both scopes. It never falls back to a throwaway key. Both files must be regular files that belong to the server's
account, with one name and mode `0600` or stricter. No other account may be able to change a folder on the way to them. On
macOS an ACL that lets another account read them is refused too. A Kubernetes Secret volume or `emptyDir` with its default modes
does not meet these rules. This has not been tried in a real cluster. Use a KMS there.

**KMS or HSM.** Embed the server and pass a provider. The private key then never enters the server process:

```python
import dataclasses

from regaudit_fhe.reports import CallableKeyProvider
from regaudit_fhe.server import build_app, load_config_from_env

config = dataclasses.replace(
    load_config_from_env(),
    signer=CallableKeyProvider(
        issuer="acme-health", key_id="srv-2027", public_pem=PUBLIC_PEM, sign_callable=kms_sign
    ),
    signing_deployment_id="prod",
    signing_audience=("regulator-x",),
    signing_timeout_s=10.0,
)
app = build_app(config=config)
```

At startup the provider signs one fixed message that fits no report. Every signature is checked before a report is returned. If the
provider fails, or takes longer than `signing_timeout_s`, the caller gets `503` with code `SIGNER_UNAVAILABLE` and no report.
Give `sign_callable` its own network timeout. A call that never returns keeps its slot. After `max_concurrent_audits` such calls,
every audit gets `503` until the server restarts.

**What the report contains.** The issuer, key ID, deployment and audience come from these settings. The run ID and time come
from the server. The caller can set none of them. `input_commitments` holds a SHA-256 digest of each named input. **The
digests have no salt, so someone who can guess a small or simple input can check the guess.** Treat a report about
sensitive data with that in mind.

**Log.** Each signed report writes a `report_signed` line with the caller's `key_id`, `primitive`, `signing_key_id`,
`audit_run_id` and `envelope_digest`. `request_gone` is `true` if the request had already
timed out, so nobody received that report. `false` does not prove delivery. A failed signature writes a `signer_unavailable` line with a
`reason`, also when the caller had already received a `504`.

**Enrolment, rotation and compromise.** Use the key for this server only. Enrol it at each verifier with `trust add --primitive`,
naming only the primitives this server runs. To rotate, enrol the new key, restart the server with it, then retire the old key
at the verifiers. Someone who controls the host can sign with the key, also through a KMS, until verifiers mark the key as compromised
with `trust revoke`.

---

## Logging

JSON, one line per request, written to stdout. The line includes
`request_id`, `method`, `path`, `status`, `duration_ms`, `client`. The
audit endpoint additionally logs `key_id`, `primitive`, `depth_consumed`,
`envelope_digest`. **The server's own logger does not write request or response bodies**;
audit payloads may carry PHI/PII.

Forward stdout to your aggregator (Loki, Datadog, CloudWatch). `serve` sets the uvicorn log level to `info`; keep it there. The
request and response bodies are not logged by the server's own logger.

Lines are plain ASCII: other characters are written as JSON `\u` escapes. `client` is the address of the
connection. `serve` does not take it from `X-Forwarded-For`, so behind a proxy it is the address of the proxy.

---

## Rate limiting

The default rate limiter is an in-process token bucket. It does not
synchronise across replicas. Two production patterns work:

1. **Single replica** — rely on the in-process bucket.
2. **Multi-replica behind a load balancer** — terminate rate limiting
   at the load balancer (HAProxy, NGINX, ALB, Cloud Armor) and set
   `REGAUDIT_FHE_RATE_LIMIT_PER_MIN` to a generous per-replica cap so
   a single misbehaving client cannot saturate one replica.

If you require strict global limits across replicas, swap the
in-process token bucket for a Redis-backed counter; the
`TokenBucketRateLimiter` interface is small enough to subclass.

---

## Resource bounds

The audit primitives are CPU-bound pure Python, and JSON Schema validation of a large array cannot be
interrupted. A 1 MiB body (the body limit) holds up to about 500 000 array elements, which cost seconds of CPU
per request before these bounds existed (see `docs/RESOURCE_BOUNDS_MEASUREMENTS.md`, AI-assisted measurements,
not an audit). The memory figures here, such as 512 MiB, are for the plaintext server only. They do not apply to the library's encrypted functions, which need several GB. The server now bounds the work at four points. Defaults are safe for a single small replica;
tune them for your deployment.

1. **Input structure (`/v1/audit` only).** Before schema validation the parsed payload is checked against the
   limits below. A violation is refused with `413`:

   ```json
   {"detail": "audit input has an array longer than the configured limit",
    "code": "INPUT_LIMIT_EXCEEDED", "limit": "max_array_elements", "maximum": 131072}
   ```

   `limit` is one of `max_array_elements`, `max_total_elements`, `max_json_depth`, `max_concordance_samples`,
   `max_disagreement_models`, `max_provenance_buckets`, `max_provenance_cells`. The refusal never echoes keys or values from the request. The CLI
   (`regaudit-fhe audit ...`) is not limited. Every setting must be a positive integer; an invalid value makes the
   server refuse to start, and there is no value that turns a limit off.

   | Setting | Default | Why this value |
   | --- | --- | --- |
   | `REGAUDIT_FHE_MAX_ARRAY_ELEMENTS` | `131072` | Policy maximum for one array (and for the member count of one object). The input schemas themselves set no `maxItems`; 131072 is a policy value, not a schema value. |
   | `REGAUDIT_FHE_MAX_TOTAL_ELEMENTS` | `524288` | Sum of all array lengths in one payload. The widest input is `fairness`: four equal-length arrays, 4 x 131072. Every primitive's largest request at the per-array maximum therefore fits; a fifth maximum array does not. Measured peak memory of such a request is about 50 MB above baseline (Python 3.12), which keeps six admitted requests (2 running + 4 queued) inside 512 MiB. |
   | `REGAUDIT_FHE_MAX_JSON_DEPTH` | `4` | The root object is depth 1. The deepest valid input is `disagreement` (`model_polynomials` is an array of 4-number arrays): depth 3. One level of headroom; anything deeper is invalid under the schemas anyway (every input schema has `additionalProperties: false`). Minimum accepted setting: 3. |
   | `REGAUDIT_FHE_MAX_CONCORDANCE_SAMPLES` | `8192` | The concordance circuit does O(n^2) vector work: measured 0.5 s at 2048 samples, 3.3 s at 8192, 9.9 s at 16384, 32 s at 32768 (loaded host, directional), and minutes at 131072, which would hold an audit slot far past any request timeout. |
   | `REGAUDIT_FHE_MAX_DISAGREEMENT_MODELS` | `32` | The disagreement circuit sums M(M-1)/2 pairwise terms over the test input. 32 models is 496 pairs (about 2 s at 131072 test points); 1024 models measured 1.45 s with only 1024 test points. |
   | `REGAUDIT_FHE_MAX_PROVENANCE_BUCKETS` | `1024` | `provenance` allocates a dense `(n_buckets, n_slots)` float64 mask matrix, `n_slots = max(next power of two >= rows, n_buckets)`; 8192 buckets took about 520 MB from a 100-byte request. The largest value any shipped example, test or benchmark uses is 16. Only powers of two work when `n_buckets` exceeds the padded row count, so 1024 is the largest useful value below the cell cap. |
   | `REGAUDIT_FHE_MAX_PROVENANCE_CELLS` | `8388608` | `n_buckets x n_slots` (2**23 cells, a 64 MiB matrix; measured peak about 65 to 75 MB above idle, so two audits running at once add about 150 MB inside a 512 MiB container). Catches many buckets combined with many rows, for example 128 buckets x 131072 rows (1 GiB), which the bucket cap alone does not. |

   **Compatibility.** The previous server accepted any payload that fit the body limit. Requests that exceeded
   the limits above now get `413` (for example a `concordance` request with more than 8192 samples, which on the
   previous server ran for tens of seconds to minutes). With the default 1 MiB body limit, the per-array limit
   is rarely the binding one: 131072 full-precision floats are about 2.6 MB. Raise `REGAUDIT_FHE_MAX_BODY_BYTES`
   together with these limits if you need the full sizes, and raise the matching memory limit.

   **Order of checks.** The body-size limit is enforced while the body is read, but a body within that limit is read
   and parsed (strictly, on the event loop, after authentication unless `REGAUDIT_FHE_AUTH_BEFORE_BODY=0`) *before*
   the structure limits and the concurrency gate can refuse it. A large accepted body therefore still costs parse
   time and memory first; only a proxy in front can refuse it earlier.
   **In-flight body bytes.** The body limit applies per request; `REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES` (default:
   the larger of 32 MiB and twice the body limit; it must be at least the body limit or the server refuses to
   start) caps the body bytes being read by all requests at once. A request that would pass it is answered
   `503 SERVER_BUSY` with `"reason": "ingress_budget"` and `Retry-After`. One API key holds at most a quarter of it, or one
   body of the largest size if that is more, and gets `"reason": "ingress_share"` beyond that. Requests whose key is not
   known share one such part. Without it, 64 concurrent 5 MB bodies
   (body limit raised to 16 MiB) were buffered before any gate could refuse them and the 512 MiB container was
   OOM-killed (`docs/RESOURCE_BOUNDS_MEASUREMENTS.md`). The cap counts bytes of bodies still being received; a
   parsed payload is bounded by the structure limits above.

   **Stalled and slow bodies.** A body that sends nothing for `REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S` (default 10 s,
   counted from the end of the headers and again after every chunk) is answered `408` with
   `{"detail": "the request body was not received in time", "code": "BODY_TIMEOUT", "operation": ...}` and the
   bytes it held are released at once; before, it held them until `REGAUDIT_FHE_REQUEST_TIMEOUT_S` (30 s) and was
   then answered `504`. This is an inactivity deadline, not a minimum transfer rate: a client that sends one byte
   every few seconds is cut off by the minimum body rate below, not by this deadline. A client that disconnects mid-body is ended quietly (no unhandled exception in the log).
   The budget is released on every exit path (success, refusal, deadline, disconnect, cancellation, timeout).

   **Compatibility of the 0.2.1 availability settings.** Disclosure for upgraders from 0.2.0:
   - A client that pauses longer than 10 s between two chunks of a request body (or between the headers and the
     body) now gets `408` (`BODY_TIMEOUT`). Before, it was allowed up to `REGAUDIT_FHE_REQUEST_TIMEOUT_S` and then
     got `504`. `REGAUDIT_FHE_BODY_IDLE_TIMEOUT_S=0` restores the old behaviour.
   - `/v1/verify` bodies deeper than 16 or wider than 65 536 now get `422 {"detail": "malformed envelope"}` instead
     of a `200` with an `INVALID` verdict. Depth counts nested JSON containers with the body object as depth 1 (the
     envelope is 2, its `result` 3). The element limit counts the lengths of all arrays in the body, and separately
     the member count of any one object or the length of any one array. A genuine envelope is depth 4 with at most
     about 3100 array elements (the widest legal provenance result, `n_buckets` 1024); every v1 and v2 envelope of
     all six primitives was verified through a real socket.
   - Schema `422` details are truncated at 2048 characters.
   The 0.1.1 limits and defaults are untouched; authentication before the body was opt-in in 0.2.1 and is the default
   since 0.3.0 (see "Authentication order" below).

   **Minimum body rate (`REGAUDIT_FHE_BODY_MIN_RATE`, `REGAUDIT_FHE_BODY_MIN_RATE_GRACE_S`).** Since 0.3.0 a body
   also needs to keep up a minimum rate. It gets 20 seconds from when the server starts reading it. Every 500 bytes
   received adds one second. A body that falls behind this deadline gets a `408` with `"code": "BODY_TOO_SLOW"` and
   the share of the body budget it held is released at once. This is how Apache `mod_reqtimeout` works with
   `body=20,MinRate=500`.

   A client that sends one byte every few seconds is now cut off after about 20 s with `408` instead of holding its
   request open until the request timeout and getting `504`. With the default 30 s request timeout this only saves
   about 10 s, and it matters more when `REGAUDIT_FHE_REQUEST_TIMEOUT_S` is raised for long audits. A client that
   keeps up 500 bytes per second from the start is never cut off by this rule, but the request timeout still bounds
   the whole request. `REGAUDIT_FHE_BODY_MIN_RATE=0` turns it off. The deadline is measured on the event loop clock
   like the idle timeout so a long event-loop stall counts against it as well. A reverse proxy in front should still
   enforce its own body timeouts and limits.

   **The idle timeout measures wall-clock time on the event loop.** If the event loop is blocked for about as long as
   the timeout, a client that was still sending can get `408`. At the 10 s default that takes a stall of about 10 s;
   a much lower setting makes it more likely.

   **Authentication order (`REGAUDIT_FHE_AUTH_BEFORE_BODY`).** Since 0.3.0 `/v1/audit` checks the bearer token and
   scope first before it reads the body. `/v1/verify` has been doing this for a while. A refused caller does not cost
   any reads or parses. However, in 0.2 the body was read and strictly parsed first so an unauthenticated 1 MiB body
   took its full parse time on the event loop (measured on an Apple-silicon laptop with Python 3.13: about 25 ms for
   1 MiB of floats, 65 ms for ints and 100 ms for small objects).

   Only the answer to an unauthenticated or unauthorised caller changes and authorised callers see no difference. A
   malformed body (`422`), a body over the limit sent without a `Content-Length` (`413`), a body that stalls (`408`),
   and a body that arrives when the body budget is used up (`503`) now get `401` or `403`. A body with a
   `Content-Length` over the limit still gets `413` since this check is made before the route. A refused client that is
   still sending a large body can get a broken pipe on its write or a reset after the answer, because the server closes
   the connection without reading the rest. In a test on a macOS loopback with 200 KB and 1 MB bodies the `401` could
   still be read every time, so a client should read the answer even when its write fails.

   Setting the variable to `0` brings back the 0.2 order. Any value other than `0` or `1` is refused at startup.

   **Verify bodies.** `/v1/verify` applies structure limits (`REGAUDIT_FHE_VERIFY_MAX_JSON_DEPTH`,
   `REGAUDIT_FHE_VERIFY_MAX_ELEMENTS`) to the parsed body before the strict envelope parse. They are separate from
   the `/v1/audit` input limits (an envelope is an aggregate result: depth 4 and about 14 to 20 members per
   container for every primitive, whatever the input size). A body over them gets the same
   `422 {"detail": "malformed envelope"}` as any other malformed envelope; a 1 MiB body of 500 000 integers
   used to be parsed in full (about 340 ms on the event loop, then `200` with `INVALID`) and is now refused in about
   65 ms. The strict parse itself still runs on the event loop.

   **Schema errors are bounded.** A `422` that reports a schema violation carries the validator's messages, which
   name the offending values, one per element. The detail is cut at 2048 characters (`... [truncated, N characters
   in all]`); a body of 100 000 wrong-typed elements used to produce a 9.3 MB answer (about 19 times the request).
   Short messages are unchanged. The validator still collects every error on a worker thread (about 2 s for
   100 000 elements) before the detail is cut, so the cost is bounded by the input limits, not by this change.
2. **Bounded concurrency with backpressure.** At most `REGAUDIT_FHE_MAX_CONCURRENT_AUDITS` audits compute at once
   (on dedicated threads) and at most `REGAUDIT_FHE_MAX_QUEUED_AUDITS` wait, each for at most
   `REGAUDIT_FHE_QUEUE_WAIT_S`. Everything else is refused immediately:

   ```http
   HTTP/1.1 503 Service Unavailable
   Retry-After: 1

   {"detail": "the server is at capacity; retry later", "code": "SERVER_BUSY",
    "operation": "audit", "reason": "queue_full"}
   ```

   `reason` is `queue_full` or `queue_wait_timeout`. `/v1/verify` has its own gate
   (`REGAUDIT_FHE_MAX_CONCURRENT_VERIFIES`, same queue length and wait). `503 SERVER_BUSY` is not the per-key
   `429` rate limit: clients should back off and retry, and operators should scale out or raise the limits.
   Because the work is pure Python, more than one or two concurrent audits do not add throughput on one CPU
   (measured); raise `MAX_CONCURRENT_AUDITS` only if you have measured a gain on your hardware. The server
   does not run the `[fhe]` backend, so the extra does not change this.
3. **Timeouts cancel.** When `REGAUDIT_FHE_REQUEST_TIMEOUT_S` expires the request is answered `504` and
   cancelled; a request waiting for a slot leaves the queue. A computation that is already running on its thread
   cannot be interrupted, so its slot stays taken until it ends: after a timeout at most
   `MAX_CONCURRENT_AUDITS` jobs, each bounded by the input limits, keep running. The same holds for `/v1/verify`: a
   verification that has already been submitted runs to the end, and in replay `record` mode it records the report
   as seen even though its caller got a `504`. A client that retries that report is then answered `REPLAY_DETECTED`.
   If instead the timeout fires before the verification is submitted (while the request is still being
   authenticated or its body read), nothing runs and nothing is recorded, and a retry is verified normally. The
   client cannot tell the two cases apart. The server logs `verify_request_abandoned` when the first can happen. Keep `REGAUDIT_FHE_REQUEST_TIMEOUT_S` well above
   the slowest replay-store operation, and treat a `504` from `/v1/verify` in `record` mode as "outcome unknown". Before this change every
   queued request still ran to completion after its 504.
4. **Probes.** `/healthz` and `/readyz` are coroutines served on the event loop, never on a worker thread.
   `regaudit-fhe serve` also lowers the interpreter thread-switch interval (`REGAUDIT_FHE_SWITCH_INTERVAL_S`,
   default 1 ms) so the loop gets the GIL back quickly while audits compute. They stay available while every audit
   slot is busy, but they are not isolated from a saturated CPU: on a one-CPU container, size
   the probe timeouts (below) for a few hundred milliseconds under full load.

### Numeric settings are validated strictly

Every numeric `REGAUDIT_FHE_*` setting must be written with ASCII digits only (a decimal point or an `e` exponent
is allowed for seconds). A value with a sign, spaces, underscores, non-ASCII digits, `nan`/`inf`, or one that is
malformed, out of range or absurdly large makes the server refuse to start (`regaudit-fhe serve` prints one line,
`refusing to start: ...`, and exits 2). An unset or empty variable means "use the default", exactly as before.

| Setting | Default | Accepted |
| --- | --- | --- |
| `REGAUDIT_FHE_MAX_BODY_BYTES` | `1048576` | 1 to 1073741824 |
| `REGAUDIT_FHE_RATE_LIMIT_PER_MIN` | `60` | 1 to 1000000000 |
| `REGAUDIT_FHE_REQUEST_TIMEOUT_S` | `30` | greater than 0, at most 3600 |
| `REGAUDIT_FHE_QUEUE_WAIT_S`, `..._HEADER_TIMEOUT_S`, `..._TIMEOUT_KEEP_ALIVE_S` | `5`, `10`, `5` | 0 to 3600 |
| `REGAUDIT_FHE_SWITCH_INTERVAL_S` | `0.001` | 0 to 1 |
| `REGAUDIT_FHE_MAX_CONCURRENT_AUDITS`, `..._VERIFIES` | `2`, `4` | 1 to 256 |

**Zero.** Zero is refused for the body limit, the rate limit and the request timeout. In 0.1.0 a rate limit of 0
was silently raised to one request a minute and a timeout of 0 (or NaN, or a negative value) answered every
request, probes included, with 504; neither was ever documented as "off". Zero is a supported, documented value only
where it names a real mode: `REGAUDIT_FHE_MAX_QUEUED_AUDITS=0` (no waiting room), `REGAUDIT_FHE_QUEUE_WAIT_S=0`,
`REGAUDIT_FHE_HEADER_TIMEOUT_S=0` (header deadline off), `REGAUDIT_FHE_LIMIT_CONCURRENCY=0` (uvicorn limit off),
`REGAUDIT_FHE_TIMEOUT_GRACEFUL_SHUTDOWN_S=0` and `REGAUDIT_FHE_SWITCH_INTERVAL_S=0` (interpreter default). An
embedding application that builds `ServerConfig` itself gets the same checks from `build_app()` (`PolicyError`).

### Connection-level settings (`regaudit-fhe serve`)

| Setting | Default | Effect |
| --- | --- | --- |
| `REGAUDIT_FHE_HEADER_TIMEOUT_S` | `10` | Closes a connection that has not completed its request headers (silent, or stalled mid-header). uvicorn has no such timer; this is a small protocol subclass (`server.header_deadline_protocol`) and does not apply to slow bodies, which `REGAUDIT_FHE_REQUEST_TIMEOUT_S` covers. |
| `REGAUDIT_FHE_TIMEOUT_KEEP_ALIVE_S` | `5` | uvicorn `--timeout-keep-alive`: idle time between requests. |
| `REGAUDIT_FHE_LIMIT_CONCURRENCY` | `256` | uvicorn `--limit-concurrency`: beyond it new requests get an immediate `503` from uvicorn (plain text, no `Retry-After`) **including probes**. Size it above the reverse proxy's connection pool. |
| `REGAUDIT_FHE_TIMEOUT_GRACEFUL_SHUTDOWN_S` | `20` | uvicorn `--timeout-graceful-shutdown`. Keep it below the orchestrator's kill grace period. |

### Sizing guidance (indicative; measure your own workload)

- **One process per container.** The rate limiter, the gates and the replay cache are per process, and the work is
  CPU-bound under the GIL, so `uvicorn --workers N` adds memory and splits the gates without making one request
  faster. Scale with replicas behind the proxy. (`serve` runs a single process; it has no `--workers` flag.)
- **CPU.** Give the container 1 to 2 CPUs. At the default limits one worst-case accepted audit costs on the
  order of 0.3 to 0.6 s of one CPU on a recent laptop-class core; budget `rate_limit x that` per key per
  minute.
- **Memory.** One maximum-size request (4 x 131072 elements) peaks about 30 to 50 MB above the idle process
  (about 80 MB, Python 3.12). Six requests are admitted at once by default (2 running + 4 waiting). In a
  `--memory 512m` container the peak was 223 MiB under a 64-way burst of 1 MiB bodies and 191 MiB under a 64-way
  burst of 5.3 MB bodies with the body limit raised to 16 MiB (`docs/RESOURCE_BOUNDS_MEASUREMENTS.md`). Allow 512
  MiB; if you raise the body limit, size the memory for `REGAUDIT_FHE_MAX_INFLIGHT_BODY_BYTES` plus six parsed
  payloads. Before the bounds, a 64-way burst of 1 MiB payloads was OOM-killed at `--memory 512m`.
- **Probes.** Use a readiness/liveness timeout of at least 2 s and a failure threshold of 3 or more; the
  image's `HEALTHCHECK` allows 5 s.

### What the limits do not guarantee

These are application-level limits. They do not prevent every denial-of-service scenario: bodies up to the body
limit from an authorised caller (from any caller with `REGAUDIT_FHE_AUTH_BEFORE_BODY=0`) are still read and parsed
before any gate can refuse them, connections and unauthenticated requests are not rate-limited by the application,
and a running computation cannot be interrupted. `REGAUDIT_FHE_LIMIT_CONCURRENCY` is enforced by uvicorn itself and
answers a plain-text `503` without `Retry-After` and without the JSON body shown above; only `SERVER_BUSY` (from the
audit and verify gates) is a structured JSON refusal with `Retry-After`. Do not assume one error format across all
overload refusals.

### Reverse-proxy requirements

The application bounds work per process; it does not replace a proxy. Exposed deployments need upstream controls for
request body size, connection limits, header and body timeouts, and per-client rate enforcement. Configure the proxy (nginx, Envoy, HAProxy,
a cloud load balancer) to:

- terminate TLS and enforce a **request-header read timeout** (nginx `client_header_timeout`), a **body read
  timeout** (`client_body_timeout`) and a **maximum body size** (`client_max_body_size`) at or below
  `REGAUDIT_FHE_MAX_BODY_BYTES`;
- limit connections and request rate **per client address**, including failed authentication (the in-process
  limiter counts only authenticated audit and verify calls, so unauthenticated floods are not throttled by the
  application);
- keep a bounded upstream connection pool to the server (below `REGAUDIT_FHE_LIMIT_CONCURRENCY`) and set an
  upstream timeout a little above `REGAUDIT_FHE_REQUEST_TIMEOUT_S`;
- retry `503` only with backoff and honour `Retry-After`; never retry `504` on a non-idempotent path blindly;
- restrict `/docs`, `/openapi.json`, `/version` and the probes to the networks that need them.

### Container limits

Always run the container with explicit limits, for example
`docker run --memory 512m --cpus 1 --pids-limit 128 ...`. The server's own memory use is bounded by the settings
above, but only a cgroup limit protects the host from a mistake in them.

---

## Docker

A multi-stage `Dockerfile` is shipped at the repository root. Build:

```bash
docker build -t regaudit-fhe:current .
```

Run:

```bash
docker run --rm -p 8080:8080 \
  -e REGAUDIT_FHE_API_KEYS="$(cat api_keys.txt)" \
  -e REGAUDIT_FHE_RATE_LIMIT_PER_MIN=120 \
  regaudit-fhe:current
```

The image runs as the unprivileged `regaudit` (UID 10001) account, has
no shell installed, and exposes only port 8080. The
`HEALTHCHECK` directive polls `/healthz` every 30 seconds; configure a
separate `/readyz` probe at the orchestrator layer. `/healthz` stays 200 while the process is alive even
when `/readyz` answers 503, so a failing readiness probe removes an instance from rotation without
restarting it.

**Do not expose the server directly to untrusted clients.** The request body is limited (1 MiB by default,
including chunked bodies), audit inputs are bounded in structure and concurrency (next section), and a request
timeout cancels the request; terminate TLS, authenticate, and enforce size, rate and time limits on every route in a
reverse proxy anyway (see "Reverse-proxy requirements"). Revoking a key in the trust store needs a server restart.

`/healthz`, `/readyz`, `/version`, `/docs` and `/openapi.json` are served without authentication by design
(`/version` discloses the library, Python and TenSEAL versions). Put them behind your ingress policy if
that is not acceptable; `/v1/*` requires a bearer token unless `REGAUDIT_FHE_DEV_MODE=1`, which disables authentication.

The `[fhe]` extra makes the TenSEAL backend importable for library use.
The HTTP server does not call it, so uncommenting the `[fhe]` install line in
the Dockerfile (adds ~120 MiB) does not make the server encrypt anything.

---

## Kubernetes (reference)

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: regaudit-fhe
spec:
  replicas: 2
  selector:
    matchLabels: { app: regaudit-fhe }
  template:
    metadata:
      labels: { app: regaudit-fhe }
    spec:
      automountServiceAccountToken: false
      containers:
      - name: server
        image: regaudit-fhe:current
        ports: [{ containerPort: 8080 }]
        readinessProbe:
          httpGet: { path: /readyz, port: 8080 }
          initialDelaySeconds: 5
        livenessProbe:
          httpGet: { path: /healthz, port: 8080 }
          initialDelaySeconds: 5
        env:
        - name: REGAUDIT_FHE_RATE_LIMIT_PER_MIN
          value: "120"
        - name: REGAUDIT_FHE_API_KEYS
          valueFrom: { secretKeyRef: { name: regaudit-keys, key: tokens } }
        securityContext:
          runAsNonRoot: true
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: { drop: [ALL] }
        resources:
          requests: { cpu: "200m", memory: "256Mi" }
          limits:   { cpu: "1",    memory: "512Mi" }
```

Add a NetworkPolicy that restricts ingress to your API gateway and
limits egress to the destinations the deployment actually requires
(KMS, observability, regulator portal — whichever apply).

---

## Production checklist

Under `confidential`, `high-assurance` or `secure-v1` the trust store must be an `entries` store built with `trust add`: see
[Upgrading a trust store without issuers](#upgrading-a-trust-store-without-issuers), and [MIGRATION_0.3.md](MIGRATION_0.3.md) for both upgrade actions.

- [ ] HTTPS termination at the ingress (TLS 1.2+, valid certificate chain).
- [ ] API keys stored in a secret manager, rotated quarterly.
- [ ] WAF in front of the server (block obvious payload classes).
- [ ] CORS allow-list explicitly populated; no `*`.
- [ ] Log forwarding to your aggregator with PII-stripping retention
      policies.
- [ ] Metrics scraped from your runtime (Prometheus, Datadog) — the
      JSON access logs are sufficient for request-rate / error-rate
      dashboards.
- [ ] Alert on `5xx` spikes, sustained `429` (capacity), `504`
      (timeouts), and any unauthenticated traffic to `/v1/...`.
- [ ] Run `regaudit-fhe schema --list` and `regaudit-fhe verify` end-
      to-end against a synthetic envelope after every deploy.
- [ ] If the server signs with a real key: `audit:sign` granted only where needed, one key for this server only, and an alert on
      `signer_unavailable` and on unexpected `report_signed` lines.
- [ ] Quarterly tabletop: rehearse key compromise + rotation.

---

## What this server still does NOT do

- Encrypt the network payload itself — that is your TLS terminator's
  job.
- Issue reports a verifier can trust, unless you
  [configure a signing key](#signing-with-a-real-key) and the verifier has
  enrolled it. Without one it signs `report.v1` with a throwaway key for each
  request, which verifies at most as `SELF_SIGNED_ONLY`.
- Check that the inputs are real. It signs what it computes from whatever an
  authorised caller sends.
- Encrypt or hold a CKKS key. The server has no encrypted path. If you use
  the library's encrypted functions elsewhere, that key is your own
  responsibility and is outside this server.
- Isolate probes from CPU saturation. `/healthz` runs on the event loop and stays prompt while audit slots are
  busy, but a computation on a worker thread shares one interpreter (and one GIL) with it.
- Interrupt a running computation. A timeout cancels the request and removes it from the queue; a job already
  computing runs to its end (bounded by the input limits and `MAX_CONCURRENT_AUDITS`).
- Throttle unauthenticated traffic or share capacity fairly between keys: the gates are first-come first-served per
  process, and one key can use all slots within its rate limit. Do both at the proxy.
- Replace your incident-response or vulnerability-management programme.

Each of those gaps is operator-side: TLS, KMS, and runbooks live with
the deployment, not with this binary.

## Where the trust store can live

**Which version this describes.** Published v0.2.1 does not have these checks. Under every profile it does not look at who owns this file or who can write to it, so do not assume it is protected. See the [advisory](advisories/trust-store-permissions-0.2.1.md), which gives the mitigations, because no patch for 0.2.x is planned. The refusals below are in the unreleased 0.3.0 source, and they are not independently security-qualified. v0.3.0 is unreleased and subject to security acceptance.

Under `confidential`, `high-assurance`, and `secure-v1`, another local account must not be able to change which keys the verifier trusts. Therefore, the trust store file needs to be one that other accounts cannot change. The file needs to be a regular file with one name. It cannot be a symlink. It needs to be owned by the account running the verifier or by root. It cannot be writable by group or others. The directories on the way to it have the same rules as below. `0600`, `0640`, and `0644` are all fine. `trust add` writes `0644`. `0660` is refused due to the lack of a way to name a trusted group.

Anything else is refused: `verify` exits 3 and the `revocation` commands exit 3 or 2 as they do for any unusable store. `serve` does not start. In the library, a `VerificationPolicy` raises a `PolicyError` for a store loaded from this file. `development` still loads it but nothing protects it. `verify`, `serve`, `trust list`, and `trust status` warn. All the results of `verify`, `serve`, and `VerificationPolicy` carry the reason `TRUST_STORE_STORAGE_UNSAFE`. The older `verify_envelope` and `verify_envelope_or_raise` have no profile and do not look at this at all. `trust add`, `trust retire`, `trust revoke`, and `trust scope` refuse any file that another account could have changed and any directory where others can write. This happens in all profiles. Writing a new file would clear that and make it look reviewed. The rules for directories below apply to any directory on the way to the file. This also includes one that only a chain of symlinks goes through. `trust add` also refuses a file where others would be able to write it. It also refuses a symlink at the store path. However, `trust retire`, `trust revoke`, and `trust scope` will edit a file where the problem is just the mode. They keep the mode so a strict profile keeps refusing it. If a store has been in this place check what it holds before fixing the mode or directory. Fixing them would not undo a change that someone has already made. All edits keep the mode of the file. `replay migrate` refuses a file with a second name or write ACL, or in a directory where others can write. This is due to the same reason. It still migrates a file that is only wrong due to its mode. This file keeps its mode so a strict profile keeps refusing it. Check what the file holds before fixing the mode. `replay migrate` cannot know if the file was changed before you start. A symlink at the file's own path is refused even if the mount is read-only. Some container platforms mount files this way. A safe symlinked directory above it is fine. Use a plain single-file mount owned by the verifier's account or root in a directory where nobody else can write. This has not been tried in a real cluster and a group-writable volume would be refused.

This is only about other unprivileged accounts. A process in the same account, an administrator, or someone restoring an older copy can still add a key. The verifier would not notice. A store built in memory with `TrustStore.from_dict` is your own code's responsibility and no file is checked for it. A store is only read once. A later change in the file would only reach a running server when it restarts.

## Where the replay file can live

**Which version this describes.** Published v0.2.1 does not have these checks. Under every profile it does not look at who owns this file or who can write to it, so do not assume it is protected. See the [advisory](advisories/replay-file-permissions-0.2.1.md), which gives the mitigations, because no patch for 0.2.x is planned. The refusals below are in the unreleased 0.3.0 source, and they are not independently security-qualified. v0.3.0 is unreleased and subject to security acceptance.

Under `confidential`, `high-assurance` and `secure-v1` the replay file needs to be one that other accounts cannot change. It needs to be a regular file with one name. It cannot be a symlink. It needs to be owned by the account running the verifier and not writable by group or others. The parent directory of the file needs to be owned by this account or root. This parent directory also cannot be writable by group or others. All the directories above it need to follow the same rules but a sticky directory such as `/tmp` is allowed above the parent directory. A new file is created with permissions `0600` whatever the umask. A good default is `0600` for the file and `0700` for its directory.

Anything else is refused: `verify` will exit with code 3. `serve` will not start. A running verifier will answer `REPLAY_STATE_UNAVAILABLE`. It will also fail closed if the file is replaced, deleted, or made writable while it is being used. This only applies to running processes. A new `verify` or a server after a restart cannot tell the difference between a deleted file and first use. It will start a new empty file. Nothing will change an existing file's mode for you. There is no way yet to name a trusted group so `0660` is refused. But `0640` and `0644` are accepted since others can read but not write them. Choose `0600` if you want to keep the report identifiers in the file private. `development` still accepts these files and will say `replay_durable: false`.

This would stop other unprivileged accounts and that is all it does. The records are not authenticated. A process running as the same account, an administrator, or someone restoring an older copy can still remove a record. The verifier would not know. A report it refused would then be able to be accepted again. A way to prevent this would be to have an independent store. This version does not have it.

These are the limits of the checks. They apply to the trust store as well. Windows is refused in strict profiles due to the inability to establish the owner and permissions. Any ACL on macOS that allows any user except this account or root to change the file or a directory above it is refused. An ACL that cannot be read is also refused. An ACL entry that allows write in Linux shows in the group bits and is refused. This was tried with real user and group entries on files and directories in one container using overlayfs. Other filesystems have not been tried. Other Unix systems are refused like Windows. `trust add`, `trust retire`, `trust revoke`, `trust scope`, and `replay migrate` still work on these systems without these checks. The owner and mode the client sees might be different than what the server enforces when using a network filesystem. The `flock`-style behaviour is also different. Therefore, this is not supported. A custom `ReplayCache` object is responsible for its own storage.

## Replacing a file that others could change

A refusal that names the mode or a second name of a file means that another account could have opened that file.
`chmod` alone is not enough: a program that opened the file earlier can still write to it. Correct the folder first,
then put a new copy in its place.

1. Stop every program that uses the file. For a replay file, that is every verifier that shares it.
2. Check the content. Compare a trust store with the keys that you enrolled. The content of a replay file cannot be
   checked this way: records may have been removed, so a report may be accepted again.
3. Copy it to a new file in the same folder and move that over the old one:

   ```bash
   umask 077
   cp store.json store.json.new && mv store.json.new store.json
   ```

   For a replay file, do this only if there is no `-journal`, `-wal` or `-shm` file beside it. If there is one, open
   the file once with the version that wrote it, so that SQLite finishes the last write, and stop that program again.
4. Start the programs again.

A private key that another account could read must be replaced, not copied: make a new key, enroll it, and revoke the
old one.

---

## Upgrading with an existing replay file

Start with [MIGRATION_0.3.md](MIGRATION_0.3.md), which covers this and the trust store together.

A replay file written by a published version does not record what policy wrote it, and rows it has purged are gone. It is refused
until migrated: `SqliteReplayCache` raises `LegacyReplayFile`, `regaudit-fhe verify` exits 3, and `serve` refuses to start. Stop every verifier using the file,
and run one of:

```bash
regaudit-fhe replay status --db replay.db
regaudit-fhe replay migrate --db replay.db --previous-max-age-seconds 86400   # the largest max_age this file ever served
regaudit-fhe replay migrate --db replay.db --previous-policy-unknown          # you do not know
```

* **A stated `max_age`** becomes the store's floor. This is your statement: the file can only refuse a value its rows contradict. Verdicts are as
  before under that setting, and a larger setting is not honoured.
* **Unknown:** every report issued up to the migration, plus the clock skew, is refused from then on (`REPLAY_HISTORY_UNKNOWN`), since it may have been
  recorded and purged. Later reports behave as before.
* **`--previous-trust-history-max-age-seconds`** states the same for trust history, at most 86400. Without it, a trust history as of the migration or earlier
  is not fresh.

The file is treated as untrusted input. Anything but the exact published shape is refused, including triggers, views, indexes and extra tables: inspect such a file
by hand, because someone changed it. The rows go into a new file, which is checked and swapped in; the original stays at `FILE.pre-migration`, unchanged. A kill at
any step leaves the whole original or the whole new file. A `FILE-journal` left by a crash is refused: let a published version open the file once. The original's mode and
group are kept, and the file must be owned by whoever runs this. A new, empty replay file needs no migration, and it also remembers nothing, so pointing a verifier
at one is an explicit decision to forget.

On a current file, floors for `max_age` and `trust_history_max_age` only go down. Going back to a larger value needs a new file. Two policies sharing one
file are held to the smaller value, so a longer service refuses a report within its own window once a shorter one has used the file:
give each its own file if that matters, knowing they then share no replay memory. Leaving out `max_age` means 30 days on a new file and
is held to the floor on an existing one. `trust_history_max_age` above 24 hours is never honoured. An unexpected object in the file at any time stops verification with
`REPLAY_STATE_UNAVAILABLE` rather than running without protection. Someone who can write the file can still make a coherent edit that nothing here detects: keep it private
to the verifier's account.

## Upgrading a trust store without issuers

A bare store (`{"key_id": "PEM"}`) or a `keys` store (`{"keys": {...}}`) does not say which issuer each key belongs to, so any
enrolled key can sign under any issuer name and be reported as trusted. That holds with one key as much as with many. `confidential`, `high-assurance` and
`secure-v1` refuse such a store: `regaudit-fhe verify` exits 2 and `serve` does not start. `development` still accepts it and says
`ISSUER_UNBOUND` in `reasons`.

**`trust migrate` does not get you back onto a strict profile.** Its issuers are your statement, and those profiles refuse them too (`ISSUER_ENROLLMENT_UNAUTHENTICATED`). The way
back is a new store built with `trust add`. The steps and what they do and do not establish are in [MIGRATION_0.3.md](MIGRATION_0.3.md#1-a-trust-store-without-issuers).
