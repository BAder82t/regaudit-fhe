# Security policy

## Supported versions

| Version | Status |
| --- | --- |
| `0.2.3` | Latest release; receives security updates. |
| `0.2.2` and earlier | Yanked on PyPI; not supported. These versions can report [wrong results](docs/advisories/wrong-results-and-limits-0.2.2.md). Upgrade to the latest release. |

Only the latest release receives security updates. See `CHANGELOG.md` and
`docs/releases/` for what each release contains and its known limitations. These
releases rely on AI-assisted testing and review. They have had no independent external
security audit, and no production assurance is claimed.

The release records for `0.1.1` and `0.2.0` use wording about review ("waived") that can be misread. An
[erratum](docs/releases/ERRATUM_2026-11-19_REVIEW_WAIVER_WORDING.md) explains what that wording does and does not
mean. The records themselves are unchanged.

## Fixed in 0.2.3

Wrong concordance and fairness results, and security gaps, in 0.2.2 and earlier are described in
[docs/advisories/wrong-results-and-limits-0.2.2.md](docs/advisories/wrong-results-and-limits-0.2.2.md). It also lists
smaller problems that 0.2.3 still has. Upgrade to 0.2.3 and compute concordance results again.

## Fixed in 0.2.2

Server resource limits, and a way around a parameter-set pin, in 0.2.1 and earlier are described in
[docs/advisories/server-limits-and-parameter-pin-0.2.1.md](docs/advisories/server-limits-and-parameter-pin-0.2.1.md).
Upgrade to 0.2.2.

## Known limitations

The four advisories below were written for 0.2.1. **They also apply to 0.2.2 and 0.2.3**, which do not change this behaviour.

The issuer attribution limitation in v0.2.1 is described in
[docs/advisories/issuer-attribution-0.2.1.md](docs/advisories/issuer-attribution-0.2.1.md).

Replay protection limitations in v0.2.1 are described in
[docs/advisories/replay-limitations-0.2.1.md](docs/advisories/replay-limitations-0.2.1.md).

Trust store file permissions up to v0.2.1 are described in
[docs/advisories/trust-store-permissions-0.2.1.md](docs/advisories/trust-store-permissions-0.2.1.md).

Replay file permissions up to v0.2.1 are described in
[docs/advisories/replay-file-permissions-0.2.1.md](docs/advisories/replay-file-permissions-0.2.1.md).

These two storage permission issues have mitigations in their advisories. No patch release for 0.2.x is planned for them.

## Reporting a vulnerability

Report it privately in one of two ways. Please do not open a public issue or pull request for it.

- On GitHub, use [Report a vulnerability](https://github.com/BAder82t/regaudit-fhe/security/advisories/new).
- Email **b@vaultbytes.com** with the subject line `regaudit-fhe security`.

Please include:

- a description of the vulnerability,
- a minimal reproduction (input or attacker model),
- the impact you observed or expect,
- any proposed mitigation.

VaultBytes Innovations Ltd will acknowledge receipt within five business
days and provide a remediation timeline within ten business days.

## Threat model

`regaudit-fhe` operates inside a standard CKKS threat model:

- The audit operator (the entity running the primitives) is honest but
  curious. This describes the intended deployment, not what ships. The shipped
  HTTP server computes on plaintext and holds no CKKS key. Its `/v1/audit/*`
  routes sign with an ephemeral key, so the output is self-signed `report.v1`,
  and no encrypted path exists in the server. The library's encrypted functions
  encrypt, evaluate and decrypt in one process, so one party sees the inputs
  and the result. They are experimental and have not been independently
  qualified.
- Auditor-public quantities are the regulation citations, the audit
  envelope schema, and a set of public group-cardinality scalars
  documented in each primitive's specification under `docs/specs/`.
- The parameter checks target 128-bit security by comparing the chain
  with a table of 128-bit limits for `N`. This is not an IND-CPA claim for a
  deployment, and a report's `security_bits` is a declaration that is never
  measured or verified. The CLI and the server run on plaintext and sign `0`;
  0.2.1 and earlier signed `128` for the same run, a field default. See
  [docs/REPORT_FORMAT.md](docs/REPORT_FORMAT.md#what-parameter_set-and-security_bits-mean).

Findings outside that model — for example, side-channel timing on the
audit operator's host — should be reported through the same channel.
