# Auth privacy hardening — proof

Scope: allowlist revocation on every cookie-authenticated request, response
privacy (`Cache-Control: private, no-store`), CSRF depth for browser
state-changing requests, and transport headers.

Base: branch `improve/aegis-main-privacy`, HEAD and `origin/main` both
`61520ef6b795b2206651122203553f649539ca39` (verified with `git rev-parse HEAD
origin/main` before any edit). No commit, no staging, no push, no deploy, no
wrangler command, no network call, no `.dev.vars` read.

This is defensive hardening only. No route, auth path, bearer access or
permission was added or broadened; `/auth/me` keeps its exact shape for a valid
session.

## Changed files

Source:

| File | Change |
| --- | --- |
| `src/http.ts` | `NO_STORE = "private, no-store"`; `json()` sets `cache-control`; new `withNoStore()` that stamps the policy without touching status, body, `Location` or `Set-Cookie` |
| `src/server/api.ts` | Allowlist re-check in the operator gate (401, no bearer fallback, no side effects); fail-closed same-origin check for cookie-authenticated state-changing requests (403); `app.use("*")` stamps `private, no-store` on every `/api` answer including the SARIF download |
| `src/google-oidc.ts` | `handleMe` takes `env` and re-checks the allowlist; `handleLogout` fails closed unless `Sec-Fetch-Site: same-origin`; redirects carry `private, no-store` |
| `src/index.ts` | Passes `c.env` to `handleMe`; wraps app-route responses in `withNoStore` (static assets untouched) |
| `src/security-headers.ts` | Adds HSTS, Permissions-Policy and COOP alongside the existing headers |

Tests (extended, nothing weakened or deleted):

`src/server/api.test.ts`, `src/google-oidc.test.ts`, `src/http.test.ts`,
`src/index.test.ts`, `src/security-headers.test.ts`, `src/auth.workers.test.ts`.

Two pre-existing browser-authenticated POST tests in `src/server/api.test.ts`
("records the signed-in operator's email on the authorization", "records the
operator who triggered a retry…") now send `origin: env.AEGIS_ORIGIN`, which is
what a real browser sends. Their assertions are unchanged.

## Exact commands

All run from `D:/SourceCode/GitHub/cloudkid-labs/aegis-main-privacy`, one
command per invocation, no inline parsing.

```
git rev-parse HEAD origin/main
node node_modules/vitest/vitest.mjs run --project node src/auth.test.ts src/google-oidc.test.ts src/security-headers.test.ts src/http.test.ts src/index.test.ts src/server/api.test.ts src/session-store.test.ts
node node_modules/vitest/vitest.mjs run --project workers src/auth.workers.test.ts src/session-store.workers.test.ts
node node_modules/vitest/vitest.mjs run --project node
node node_modules/vitest/vitest.mjs run --project workers
node node_modules/typescript/bin/tsc --noEmit
```

## RED (tests added, source at `61520ef`)

Command: the focused node run above.

```
 Test Files  5 failed | 2 passed (7)
      Tests  24 failed | 117 passed (141)
```

The 24 failures were exactly the new assertions, for example:

```
FAIL src/google-oidc.test.ts > handleLogout > refuses when Sec-Fetch-Site is absent (fail closed)
  AssertionError: expected 302 to be 403
FAIL src/google-oidc.test.ts > handleMe > reports signed-out once the email leaves the allowlist
  AssertionError: expected { authenticated: true, …(1) } to deeply equal { authenticated: false }
FAIL src/http.test.ts > json helpers > json marks every response private and uncacheable
  AssertionError: expected null to be 'private, no-store'
FAIL src/index.test.ts > response privacy > marks an auth redirect private and uncacheable …
  AssertionError: expected 'no-store' to be 'private, no-store'
FAIL src/security-headers.test.ts > sets the transport and isolation headers
  AssertionError: expected null to be 'max-age=31536000; includeSubDomains'
FAIL src/server/api.test.ts > operator gate: allowlist revocation > denies a session whose email left the allowlist …
  AssertionError: expected 200 to be 401
FAIL src/server/api.test.ts > operator gate: same-origin … > refuses a cancel from a foreign Origin
  AssertionError: expected 200 to be 403
```

The RED run was produced by reverting only the five source files to `HEAD`
(`git checkout -- …`) with the new tests in place, then restoring the
implementations; the same source state was re-run afterwards to confirm GREEN.

## GREEN (source implemented)

Focused auth / session / security-headers / routing node run:

```
 Test Files  7 passed (7)
      Tests  142 passed (142)
```

Worker routing and session tests against the real `wrangler.jsonc` and a local
D1 with the real migrations:

```
 Test Files  2 passed (2)
      Tests  10 passed (10)
```

Whole node project:

```
 Test Files  16 passed (16)
      Tests  313 passed (313)
```

Whole workers project:

```
 Test Files  7 passed (7)
      Tests  65 passed (65)
```

Type check:

```
node node_modules/typescript/bin/tsc --noEmit
TSC_EXIT=0
```

(no output, exit status 0)

## What the new tests pin

Allowlist revocation

- A cookie session whose email is no longer in `AEGIS_ALLOWED_EMAILS` gets 401
  `{error:"Unauthorized"}` from `/api/scans` and from
  `POST /api/scans/:id/cancel`; the Durable Object is not called, nothing is
  dispatched, the scan stays `running`, and a bearer key sent alongside the
  cookie does not rescue the request.
- Empty and missing allowlists deny every session.
- Matching is case-insensitive in both directions.
- Bearer automation without a session cookie is unaffected.
- `/auth/me` returns `{authenticated:false}` for a removed operator, an empty
  allowlist and a missing allowlist; a valid session still returns
  `{authenticated:true,email}` unchanged.
- The same is pinned end-to-end in `src/auth.workers.test.ts` through
  `SELF.fetch`.

Response privacy

- `json()`, `jsonError()` and every `readJsonBody` error carry
  `Cache-Control: private, no-store`.
- The Worker entry stamps it on a successful API response, an API 401, an API
  404, `/auth/me`, the `/auth/google/start` redirect (Location and Set-Cookie
  unchanged) and the refused logout.
- The SARIF download keeps `content-type: application/sarif+json` and its
  `content-disposition` while gaining the policy.
- A static asset keeps its own `cache-control` (`public, max-age=…, immutable`).
- `withNoStore` preserves status, body, `Location` and every `Set-Cookie`
  value, and leaves null bodies null.

CSRF depth

- `POST /api/scans/:id/cancel` with no `Origin` → 403, nothing cancelled.
- With `https://evil.example`, `null`, `https://aegis.test/` (trailing slash)
  or an upper-cased origin → 403.
- `POST /api/scans/:id/retry` from a foreign origin → 403, no dispatch, no
  extra scan row.
- The configured origin → 200 and the cancel lands.
- Reads (GET) need no `Origin`; bearer automation needs none; an unconfigured
  `AEGIS_ORIGIN` fails closed.
- Logout is refused (403) when `Sec-Fetch-Site` is absent, `same-site` or
  `cross-site`, and the session row survives; only `same-origin` deletes it.

Transport headers

- `strict-transport-security: max-age=31536000; includeSubDomains`,
  `permissions-policy: geolocation=(), camera=(), microphone=()` and
  `cross-origin-opener-policy: same-origin` on app and static responses.
- CSP, `x-frame-options`, `referrer-policy` and `x-content-type-options` are
  unchanged; `cache-control` and `set-cookie` pass through untouched.

## Limitations

- No browser journey was run. The dashboard shell, its `fetch` calls and the
  real Google sign-in were not exercised; only the Worker's request handling
  and the D1-backed worker tests were.
- No production data and no production secrets were touched. Allowlist values
  in tests are synthetic (`operator@example.com`).
- No scheduler, Durable Object alarm or executor path was changed or tested.
- Nothing was deployed; no wrangler command was run.
- `src/handlers/`, `src/pages/`, `src/styles/`, `src/client/`, `src/config/`,
  `README.md`, `package.json`, `yarn.lock`, workflows, `tools.json` and
  `scripts/` were not modified by this work.
