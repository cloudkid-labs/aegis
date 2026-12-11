# Aegis

Offline inventory for an asset-owner team. Enroll an approved domain, import public-source observations or an existing SARIF 2.1.0 report, compare collections and review findings. No probes, public-provider calls, external executor, or evidence replay. **Open sample** works without credentials. No sample rows enter your workspace.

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

Select a domain, then choose a JSON file. Build the envelope as shown under **Accepted file format**. SARIF envelopes have `format: "sarif-2.1.0"`, `source`, timezone-qualified `observedAt`, and `log` instead of `records`. Use inert identifiers for sources/references; do not put secrets in identifiers or paths. Messages and captures are discarded. Only in-scope HTTP(S) locations are projected; query values and credentials never enter storage. Coverage describes the file, not the domain. A missing record is not proof of remediation. Details: [interfaces and limits](SPEC.md).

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
2. Prepare separate staging bindings, allowlisted roots and operator; export and validate a backup. Ship the contained revision **before** the additive inventory migration. Roll back to a contained reader only, never to the original executor. `WRITES_DISABLED=true` pauses new inventory writes without undoing the migration. No destructive down migration.
3. Apply migrations on approved staging, deploy with `RELEASE_REVISION` set to the exact commit, then run `node scripts/verify-ready.mjs HTTPS_STAGING_ORIGIN GIT_SHA`. A 403, stale SHA, missing migration or retention lag fails verification. No public provider integration or production deployment enabled by this PR.
4. New snapshots are hidden after 90 days; minimal mutation events age out after 180. Bounded hourly purge of **new tables only** requires explicit `PURGE_APPROVED=true`. `/api/ready` reports pending expired rows independently of cron; investigate lag and keep cleanup disabled until retention and backup policy approved. Legacy deletion requires a separate decision.
