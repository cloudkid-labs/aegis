# Aegis Defensive Audit — origin/main at 61520ef

**Date:** 13 December 2026
**Baseline:** commit `61520ef6b795b2206651122203553f649539ca39`, tree `43b39056530f6c4ab44461690d4103aad51f5704`, 78 tracked files [G]
**Focus:** first-party privacy, access control, data retention and release trust.

## Scope and baseline

- This audit describes the tree at the commit above, which is the tip of `origin/main` and of the local branch under review [G].
- Excluded from evidence: `src/client/account.browser.mjs`, which is untracked in-progress work in the working directory [G]. No claim below depends on it.
- Not credited: branch `origin/Codex/passive-osint` is not an ancestor of this baseline, so none of its pending changes are treated as present here [G].
- Line anchors are file:line at the stated commit; symbols are named where a line number alone would be ambiguous.

## Method

Static reading of the repository only. No tests were run, no network calls were made, no production or Cloudflare commands were issued, no credentials or secret values were read, and `.dev.vars` was not opened. Nothing was built or deployed.

## Evidence labels

- **[S]** — static source at 61520ef6, read directly.
- **[G]** — git or GitHub metadata observed for this baseline.
- **[U]** — not verifiable from the repository; stated as an open question, never as fact.

## 1. Evidenced controls

### 1.1 Present in the code and configuration ([S])

| Area | Control | Anchor |
|---|---|---|
| Session cookie | `__Host-aegis_session` with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/`, no `Domain` | `src/session.ts:16,43-45` |
| Session token | 32 bytes from the platform CSPRNG, base64url encoded; only the SHA-256 is persisted | `src/session.ts:39-41,52-55`; `src/session-store.ts:19-24`; `migrations/0002_sessions.sql:4-9` |
| Session lifetime | Fixed 7-day TTL, not sliding; expiry enforced by the SQL predicate, so an expired row never resolves | `src/session.ts:19`; `src/session-store.ts:26-31` |
| Session input handling | Cookie that is not exactly 43 base64url characters is refused before any D1 round trip | `src/session.ts:64-68` |
| Logout | Row delete, effective on the next request; cross-site logout refused when the browser reports it | `src/session.ts:71-75`; `src/google-oidc.ts:246-252` |
| OIDC flow | Authorisation code with PKCE S256, plus `state` and `nonce` stored in a short-lived `__Host-` cookie | `src/google-oidc.ts:112-145` |
| ID token checks | Issuer and audience verified, nonce compared in constant time, `email_verified` required, subject and email required | `src/google-oidc.ts:151-168` |
| Admission | Deny-by-default allowlist; an empty or unset list parses to an empty set and admits nobody | `src/google-oidc.ts:61-72,233-236` |
| Post-login redirect | Clamped to the dashboard root; absolute, protocol-relative, backslash and control-character inputs fall back | `src/google-oidc.ts:48-58` |
| Redirect URI | Built from configured origin, never from the request `Host` header | `src/google-oidc.ts:74-77,130-133` |
| API bearer gate | Both supplied and expected keys are hashed before a constant-time compare; an unset expected key always fails | `src/auth.ts:14-19,27-32` |
| Route gating | Operator middleware on `/scans` and `/scans/*`; the executor callback sits outside it and carries its own token | `src/server/api.ts:42-66` |
| JSON input | Content type must start with `application/json` before the body is read, then an 8 KiB cap applies | `src/http.ts:2,24-37` |
| Dashboard rendering | Elements built with `createElement` and `textContent` only; no `innerHTML` path for API data, and a build test asserts the shipped script never contains it | `src/pages/index.astro:289-307`; `src/assets.workers.test.ts:40-47` |
| CSV export | Cells beginning with a formula prefix after whitespace are prefixed with a single quote before quoting | `src/pages/index.astro:698-703` |
| PDF export | Every string value is passed through an HTML-escape function before the report markup is written to the new window | `src/pages/index.astro:715-718` |
| Build output | Astro is configured so CSS and client scripts are always emitted as external hashed files, matching `script-src`/`style-src 'self'` | `astro.config.mjs:14-29` |
| Response headers | CSP with `default-src 'none'`, `frame-ancestors 'none'`, `form-action 'none'`; plus `X-Frame-Options: DENY`, `nosniff` and a referrer policy, stamped on every response including static assets | `src/security-headers.ts:1-19`; `src/index.ts:43-50` |
| Host surface | One custom domain route; `workers_dev` and `preview_urls` disabled | `wrangler.jsonc:8-9,42-47` |
| Callback token | HMAC-SHA256 over scan id and expiry, `v1` prefix, numeric expiry checked, constant-time compare | `src/callback-token.ts:22-38` |
| Callback replay | Token verified inside the scan's Durable Object and recorded as used, so one token yields one callback | `src/scan-coordinator.ts:61-77` |
| Timeout | Alarm UPDATE is conditional on a non-terminal status; the event is written only if that UPDATE landed | `src/scan-coordinator.ts:84-102` |
| Runner credentials | Only a short-lived per-scan callback token is dispatched to CI; the operator key and session stay server-side | `src/handlers/scans.ts:52-66`; `src/server/api.ts:42-47` |
| Runner input handling | Untrusted values arrive as environment variables and containers are started with an argument vector, not a shell string | `.github/workflows/aegis-explore.yml:50-61`; `scripts/run-scan.mjs:22-28,205` |
| Log hygiene | The callback token is masked in the run log before any other step | `.github/workflows/aegis-explore.yml:23-24`; `.github/workflows/aegis-invasion.yml:29-30` |
| Local bindings | D1 and R2 bindings are local-only in config; no `remote: true` is set | `wrangler.jsonc:70-84` |
| Authorisation record | One row per invasion scan, primary keyed by scan id, plain INSERT so a second write fails rather than overwrites | `migrations/0003_authorizations.sql:1-8`; `src/scan-store.ts:345-358`; `src/handlers/scans.ts:206-241,275-295` |
| Event trail | Status changes and confirmations append events; no update or delete path for events exists | `src/handlers/scans.ts:240-241,332-333,415-417`; `src/scan-store.ts:285-290` |
| Status transitions | Compare-and-set on the current status, so a late callback, alarm or cancel cannot overwrite a terminal verdict | `src/scan-store.ts:235-249` |
| Target validation | Rejects non-HTTP(S), loopback, RFC1918, link-local, `0.0.0.0/8`, `.internal`, `.local` and IPv6 loopback by name | `src/handlers/scans.ts:14-23`; `scripts/run-scan.mjs:42-54` |
| Hard caps | Eight URLs per invasion, 1800 s baseline and 3600 s active timeouts, 24 h Durable Object ceiling, 8 KiB create body | `src/limits.ts:9-15`; `src/scan-coordinator.ts:5`; `src/http.ts:2` |
| Active mode | Invasion create requires `authorization.confirmed === true` before any row or dispatch | `src/handlers/scans.ts:206-217` |
| Local secrets | `.dev.vars` ignored, only a placeholder example tracked | `.gitignore:3`; `.dev.vars.example:1-9` |
| Error shape | Unexpected API errors and misses answer the same generic JSON envelope, with detail kept in the server log | `src/server/api.ts:84-92` |
| Sign-in failure logging | Failure reason is logged without the candidate address; the address is only used for the allowlist decision | `src/google-oidc.ts:206-210,233-236` |
| Deploy gate | Build, `tsc --noEmit` and the full vitest run execute before the deploy step; the pull-request workflow runs the same set plus a dry-run deploy | `.github/workflows/deploy-aegis.yaml:23-27`; `.github/workflows/devtest-aegis.yaml:22-26` |

### 1.2 Platform-enforced, not provable from the repository ([U])

| Reliance | Why it stays [U] |
|---|---|
| Edge TLS, WAF, DDoS absorption, bot handling | Configured outside the repository and not demonstrable from source; the app itself sets no HSTS (`src/security-headers.ts:12-18` [S]) [U] |
| Encryption at rest for D1, R2 and Durable Object storage | Provider-side property; no repository artifact can confirm it [U] |
| Storage and rotation of the Worker secrets supplied by the deploy operator | Values are never in the tree; the commands are documented but the operational state is not (`README.md:41-45` [S]) [U] |
| Workers log and trace retention | Sampling and `persist` are visible (`wrangler.jsonc:10-25` [S]); the retention window is a platform setting [U] |
| R2 object lifecycle | The bucket is created out of band (`README.md:38-40` [S]); no lifecycle rule exists in the tree [U] |
| GitHub repository visibility, environment rules and ruleset enforcement | Only partially observable as metadata, never from source [U] |
| Identity-provider account security and MFA on the operator account | External to this system [U] |

## 2. Prioritised gaps

Each row ends with one owner decision and one non-operational way to verify the gap still stands. "Non-operational" means reading files at the baseline, not probing a running system.

| ID | Gap | Evidence | Owner decision | Non-operational verification |
|---|---|---|---|---|
| P1 | No retention window and no deletion path for captured third-party HTTP exchanges kept as finding proof and as raw artifacts in object storage; the only DELETE statement in the Worker is the session row | `migrations/0004_finding_proof.sql:6` [S]; `src/normalizers/invasion.ts:87-104,154-166` [S]; `src/handlers/callback.ts:39-48` [S]; `src/session-store.ts:35` [S]; `README.md:13` lists retention as unbuilt [S] | Decide whether a retention window plus delete path for proof text and stored artifacts must ship before access widens beyond the current single operator, or whether indefinite retention is accepted risk | Read those four files plus the migrations directory at HEAD and confirm no expiry column, delete statement, scheduled job or bucket lifecycle entry exists for proof or artifact data |
| P2 | Credential lifecycle is manual: expired session rows are never pruned (an expiry index exists but nothing ever prunes by it), there is no revoke-all, the automation key is static and records its actor as the literal string `api-key`, and a second executor secret is declared and documented but never read | `migrations/0002_sessions.sql:11` [S]; `src/session-store.ts:11-15` [S]; `src/server/api.ts:26,59-61` [S]; `src/auth.ts:27-32` [S]; `src/env.ts:15` and `README.md:42` with no code consumer [S] | Decide whether to add session pruning and revoke-all, and to either wire the unused executor secret or delete it, before a second operator or automated client is admitted | Read `session-store.ts`, `server/api.ts` and `env.ts` at HEAD and confirm which functions and consumers exist; a repository-wide search for the unused secret name returns only its type declaration, the example file, the test config and the deploy notes, with no runtime consumer |
| P3 | CI and deploy trust is thin: no workflow declares a `permissions` block, actions are pinned to mutable major tags, one container image floats on a moving tag, push to main applies remote migrations and deploys with no environment approval, concurrency lock or rollback step, and there is no dependency, code-scanning or secret-scanning configuration in the repository | `.github/workflows/deploy-aegis.yaml:1-35` [S]; `.github/workflows/aegis-explore.yml:27,35` [S]; `tools.json:80,90` [S]; `.github/` contains workflows only [S] | Decide whether least-privilege permissions, commit- or digest-pinned references, a protected deploy environment and a rollback path are required before the next main-branch deploy, or are scheduled debt | Read the four workflow files and list `.github/` at HEAD; confirm which keys are absent and which references are tags rather than digests |
| P4 | Response and request hardening has edges: JSON API responses carry no cache directive, so a browser or intermediary may retain sensitive bodies; cancel and retry never read or check a body, so the JSON content-type defence does not cover them; logout proceeds when the same-site signal header is absent | `src/http.ts:4-9` [S]; `src/handlers/scans.ts:301-310,486-495` [S]; `src/server/api.ts:77-82` [S]; `src/google-oidc.ts:247-250` [S] | Decide whether to add a no-store cache directive to JSON responses and to require an explicit same-site signal on logout before the console is exposed beyond one operator | Read `http.ts`, `google-oidc.ts` and the two handlers at HEAD and confirm the header and the body-parsing calls are still absent |
| P5 | Target validation is name-based only: it inspects the hostname string with no IP canonicalisation and no resolution, so a name that resolves to a non-public address passes; the rule is copy-pasted between Worker and executor with a comment admitting it must be kept in step by hand | `src/handlers/scans.ts:14-23` [S]; `scripts/run-scan.mjs:42-54` [S] | Decide whether to add a resolution-time re-check of the resolved address before scanning, or to accept name-based validation as bounded by per-scan written authorisation | Read both implementations at HEAD, diff the patterns statically, and confirm no resolver call or resolved-address check exists in either |
| P6 | Privacy and host hygiene: the operator address is committed as a plaintext variable, the security header set omits HSTS, Permissions-Policy and COOP, observability runs at full sampling with persistence and no retention setting, the Durable Object's used-token keys are never pruned, and the artifact bucket is created out of band | `wrangler.jsonc:68` [S] and its committed history [G]; `src/security-headers.ts:12-18` [S]; `wrangler.jsonc:10-25` [S]; `src/scan-coordinator.ts:73-75` [S]; `README.md:38-40` [S] | Decide whether to move the operator identity out of a committed variable, close the header and retention gaps, and bound Durable Object key growth before production traffic increases | Read `security-headers.ts`, `wrangler.jsonc` and `scan-coordinator.ts` at HEAD and confirm which headers, retention keys and prune paths are absent |

## 3. Release-trust observations at the baseline ([G])

Read-only metadata observed on 12 December 2026 at 23:25:22 UTC:

- The main tip `61520ef` is a merge commit [G].
- One pull request is open and still a draft (head `7d74cf8`, branch `Codex/passive-osint`), with no reviews recorded and a clean merge state [G].
- The Aegis Explore and Aegis Invasion workflows are disabled manually, and no run is queued or in progress anywhere in the repository [G].
- No releases, tags or deployment records exist [G].
- Main is protected by a ruleset that requires zero approving reviews and no status checks [G]. A clean merge state therefore means "no conflict", not "reviewed" and not "CI-endorsed".
- The offline branch `origin/Codex/passive-osint` is not an ancestor of this baseline, and its changes are not credited in this audit [G].

## 4. Unknowns

- Whether the deployed Worker matches `61520ef`; no deployment record links a commit to a live version [U].
- Whether any stored proof or artifact in production holds third-party personal data, and how much has accumulated [U].
- Repository visibility, environment protection rules and the exact ruleset scope as configured today [U].
- The R2 lifecycle state, Workers log retention and any at-rest encryption guarantees [U].
- The scope and expiry of the automation token used for CI, and the production secret values themselves [U].
- Whether disabled scanner workflows are deliberately parked or accidentally left off [U].
- Whether the committed operator address has been rotated or replaced since it entered history [U].

## 5. Status of this document

This is a descriptive defensive audit, not a release approval, a penetration test result or a compliance attestation. Nothing here certifies the system as safe to expose, and the gaps in section 2 remain open until an owner records a decision against each one.

No production system, workflow, credential or deployment was created, modified or exercised in the course of this review. The only artifact produced is this document.
