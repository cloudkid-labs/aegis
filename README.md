# Aegis

Inventory and evidence review for an asset-owner team. Import, compare and review evidence offline. The deployed service is passive: no target-facing probes, external executor or evidence replay. An opt-in **local-only** Blue Team CLI can run bounded, owner-approved defensive assessment from your own machine; it is never imported by the Worker or executed in CI. Optional scheduled registration checks are off by default. **Open sample** works without credentials. No sample rows enter your workspace.

## Local development

Node 24, Yarn Classic, Python 3 with `jsonschema` (browser validation only):

```sh
yarn install --frozen-lockfile
yarn build
yarn wrangler d1 migrations apply AEGIS_DB --local
yarn wrangler dev --local
```

Copy `.dev.vars.example` to `.dev.vars` for an authenticated local workspace; set `AEGIS_ORIGIN` to the exact origin, register its Google callback, enroll only verified team emails and configure `AEGIS_ROOTS` (exact approved roots, empty denies enrollment). For local dev use loopback bindings/routes only; the fixture in `scripts/browser-test.mjs` shows an isolated config. No bearer API keys. The session allowlist is evaluated on each request. Logs must not include headers, query strings or upload bodies.

## Import and review

1. Sign in to the dashboard and enroll an allowlisted root. Import inventory observations and an existing SARIF 2.1.0 report or supported native projection for that root.
2. For Pipeline review, select one unexpired snapshot of each kind. Optionally supply `producer,sourceRuleId,advisoryId` mappings (IDs only). Both producer and source rule ID must match exactly. A named operator must approve the pair and mappings; enrollment and imports grant nothing.
3. Review occurrences in order of reported severity. Check the exact inventory host match or lack of one, advisory attribution and source coverage. Matches never confirm risk automatically. Missing evidence never confirms a fix.
4. Signed-in staff record each remediation transition with the current version and an inert evidence ID, never a URL. Inspect the audit history or revoke approval to stop review and remediation updates.

For JSON envelopes, use `format: "sarif-2.1.0"`, `source`, timezone-qualified `observedAt`, and `log` instead of `records` for SARIF. Keep secrets out of identifiers and paths. Messages and captures are discarded. Only in-scope HTTP(S) finding locations are projected; query values and credentials never enter storage. Coverage describes the file, not the domain. Details: [interfaces and limits](SPEC.md).

## Scheduled registration checks

Verisign RDAP is independent of Pipeline and **off by default**. Provider terms and limits still await separate approval. An absent or false `RDAP_TERMS_APPROVED` blocks grants and checks. Checks also require a named operator’s revocable grant of up to 90 days for an exact enrolled two-label `.com` or `.net` root.

Only scheduled work may contact `https://rdap.verisign.com`, at most once per scope per UTC day, including failed attempts. Neither dashboard actions nor imports request a lookup. Only the outcome and available registration and expiry dates are kept, never raw responses or contact data.

## Local Blue Team active assessment

The Blue Team active scanner is an **opt-in, local-only CLI** under `scripts/blue-team/` with entry point `scripts/blue-team-scan.mjs`. It is additive and isolated: the deployed Worker, API routes, cron and CI never import or execute it, and tests use only local loopback fixtures with injected resolvers (no live scans or external network calls).

```sh
# Owner-confirmed assessment of an exact root (runs locally only)
yarn blue-team --target example.com --authorized-by "Operator Name" --confirm-authorized
# Local lab fixture / loopback testing only
node scripts/blue-team-scan.mjs --target lab.example.test --authorized-by "Operator Name" --confirm-authorized --allow-private
```

- **Authorization required first:** `--authorized-by <name>` (non-blank printable; zero-width/format characters rejected) and `--confirm-authorized` must both be supplied. Refusal happens before any resolver, socket or filesystem write; `--help` does no network or disk writes. Any syntactically valid multi-label domain is accepted as `--target` after confirmation, but it must not be a URL, path, credential, wildcard, IP literal, single label, or public-suffix/shared-hosting root. Public suffixes are checked against a vendored Public Suffix List snapshot (`scripts/blue-team/public_suffix_list.dat`, ICANN + PRIVATE sections, exact/wildcard/exception algorithm, fail-closed if unreadable) plus a small supplemental shared-hosting set including `wordpress.com`. Scope is exact root or dot-descendant only. The operator must have explicit permission to test the target.
- **Bounds and safety:** common-label DNS enumeration (~40 labels + root/www; default max 20 hosts, 64 DNS queries, max 4 resolved addresses per host; DNS and distinct-host caps apply across enumeration plus crawl/redirect/sensitive-path requests), TCP connect port discovery over the common port list (cap 64 ports, 8 concurrent, ~800 ms timeout), same-scope GET/HEAD crawl on explicit HTTP(S) port allowlist 80/443/8080/8443 for default seeds/crawl (default 25 pages, depth 2, 150 requests, 5 s timeout, ~100 ms delay, 256 KiB streamed cap, max 4 redirects revalidated per hop; custom/non-web open ports receive zero HTTP bytes), TLS handshake inspection, and non-destructive header/cookie/version/TLS/sensitive-path signature checks (header/cookie/version findings deduped per origin; CSP/frame checks on HTML 2xx only; version evidence limited to an allowlisted product/version token). `--allow-private` is **lab-only** and relaxes only RFC1918/loopback/ULA addresses; metadata (parsed bytes, including non-canonical IPv6 and IPv4-mapped forms), link-local, site-local, 6to4/Teredo/ORCHID, documentation, multicast, reserved ranges, scope/authorization, redirect and TLS verification rules stay enforced. No request bodies or `Authorization`/`Cookie` request headers are sent; checks are GET/HEAD/TCP/TLS only.
- **Outputs:** `--out <dir>` defaults to `blue-team-report` and must be absent or empty. The CLI writes `blue-team-report.md` (prioritized findings with impact, evidence, CWE, concrete remediation and verification, assets, coverage/limitations and import steps), `blue-team-report.json`, `blue-team-observations.json` (exact `aegis-observations-v1` envelope) and `blue-team-findings.sarif` (exact `sarif-2.1.0` Aegis envelope wrapping a SARIF 2.1.0 log from producer `blue-team-pipeline`; exact pretty-written size ≤256 KiB, trimmed results reported in coverage and mark partial). The observations and SARIF files are directly importable into an Aegis scope without a hand-built wrapper. Raw bodies, query values, credentials, cookie names/values and auth headers are never stored; wildcard DNS, caps, truncation, dropped SARIF results or errors mark coverage partial, while excluded off-scope links/redirects are counted separately. Absence of a finding is not proof of a fix.
- **Verification:** `node --check` on the new `.mjs` files and `npx vitest run scripts/blue-team` (fixture-only, no external network). No live external scan is run in tests or CI.

## Verification compute provider

This setting selects where verification and maintenance jobs run: the static
build, the type check, the unit tests and the browser regression suite. It is
read-only configuration — `src/config/execution-provider.ts` models and
validates the setting and nothing else. There is no execution wiring in this
change: the module does not dispatch, schedule or enqueue a job.

GitHub Actions is the default and the fail-closed fallback. A missing, blank
or unrecognised provider value resolves to `github-actions`.

The Agent37 container option is disabled unless it is explicitly enabled
(`enabled: true`) together with a validated container image reference and a
resource ceiling. The image reference must be lowercase, must not contain
whitespace, shell metacharacters, path traversal or option-like values, and may
carry an optional `:tag` or an `@sha256:` digest of 64 hexadecimal characters.
Resource ceilings are at most 2 CPU, 4096 MB of memory and 12 GB of disk; a
value above a ceiling is rejected rather than truncated. When any of these
checks fail, the provider resolves to disabled with a stated reason.

No remote instance, container or credential was provisioned or contacted while
adding this setting.

## Verification

```sh
yarn tsc --noEmit && yarn test
yarn test:migration
yarn playwright install --with-deps --only-shell chromium
yarn test:browser
yarn wrangler deploy --dry-run
node scripts/audit-gate.mjs
```

Browser gate builds on `yarn build`, seeds a temporary **local** D1, imports two collections and SARIF, triages via keyboard, validates the downloaded file against the [OASIS schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json), and rejects external browser requests. Guarded CI runs on PRs; no automatic deploy on merge. The six moderate dependency audit paths map to `css-what` in Astro's build-time SVGO dependency (not used to parse uploads or bundled in the Worker). Exceptions: GHSA-4x64-245j-54h4, GHSA-2xp8-p559-r942, GHSA-9j36-46c5-8qff. Owner: Aegis maintainers. Expires 2027-01-11; revisit when upstream SVGO upgrades. No unreviewed high/critical permitted.

## Rollout and rollback — owner approval required

1. Keep GitHub scan workflows disabled; verify outstanding jobs in GitHub. A legacy scan's stored status is not a remote stop signal. Review old logs and inventory D1/R2 and credentials with the owner; rotate separately if required. This release never reads raw legacy artifacts or alters historical tables.
2. Prepare separate staging bindings, allowlisted roots and operator; export and validate a backup. Ship the contained revision **before** the additive inventory migration. D1 schema 6 is additive. Roll back to a contained reader only, never to the original executor. Keep writes and scheduled checks off (`WRITES_DISABLED=true`, `RDAP_TERMS_APPROVED` absent or false). No destructive down migration.
3. Apply migrations on approved staging, deploy with `RELEASE_REVISION` set to the exact commit, then run `node scripts/verify-ready.mjs HTTPS_STAGING_ORIGIN GIT_SHA`. A 403, stale SHA, missing migration or retention lag fails verification. Production release, RDAP activation and purge each require separate owner approval.
4. Pipeline approval and review expire when either snapshot expires or 90 days after approval, whichever comes first. Other new evidence lasts up to 90 days; minimal audit events last 180 days. Expired evidence is hidden immediately. Bounded hourly purge of **new tables only** requires explicit `PURGE_APPROVED=true`. `/api/ready` reports pending expired rows independently of cron; investigate lag and keep cleanup disabled pending purge approval. Legacy deletion requires a separate decision.
