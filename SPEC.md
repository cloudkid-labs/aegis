# Aegis — passive OSINT and defensive evidence review

Status: implemented on draft PR #20; locally verified, not deployed. Release remains owner-gated. [Audit and senior review](docs/aegis-audit-2026-12-11.md). This spec supersedes Phase 2 launch requirements for the supported release; historical design remains untouched.

## §G Goal

Help one asset-owner team answer: **What did public sources observe about our domain, what changed, how complete was collection, and which imported finding needs review?** Keep evidence traceable from overview to export.

## §C Constraints

- C1. Passive metadata only; offline import and triage of existing findings. No target-facing probes, crawlers, shell jobs, automated attacks, exploit development, payload generation, or evidence replay. Imported data never triggers network activity.
- C2. Keep Astro `7.4.4` static shell, Hono `4.13.14` Worker, D1, existing R2 legacy storage and Google OIDC as baseline, not requirements to retain vulnerable versions. Preserve Node/Workers contract tests. No multi-tenant auth, plugin registry, graph DB, external runner, or new queue in first slice.
- C3. Single shared workspace, named operators. Domain enrollment is an inventory boundary, not proof of ownership, live reachability, or permission to test. Restrict capability at server; hiding buttons is insufficient. Legacy records are read-only; raw legacy evidence withheld pending owner review.
- C4. First useful release ingests sanitized observations and SARIF offline. Optional first live **public metadata** integration only after owner chooses provider, verifies terms/limits, and approves retention. Prefer RDAP registration metadata over unvetted CT search endpoint. No bulk person OSINT, raw traffic, credential collections, or arbitrary provider URLs.
- C5. Default planning limits: 50 items/page, 200 records/import, 256 KiB UTF-8 import limit, 4 KiB UTF-8 projected record limit, 90 days new observations/evidence, 180 days minimal mutation events, no raw uploads retained. Existing data untouched until inventory, backup, and approved retention decision. These are product ceilings, not platform guarantees.
- C6. No production deployment, runner cancellation, or secret change in this audit. Owner containment required before release: disable workflow dispatch at GitHub, verify outstanding jobs have stopped there, and review previous job/log visibility and credentials. Rollback may restore reads, never launch capability.

## §I Interfaces

- I.scope. `POST /api/scopes {domain}`; `GET /api/scopes?cursor=`. Store `scopeId`, normalized DNS name, actor, UTC creation time. Domain only: lowercase IDNA ASCII; reject URL, IP, wildcard, empty label, and names outside a deployment-configured exact root list; operator must curate that list to exclude public suffixes. Child host match uses exact name or dot-delimited suffix. A single operator-approved exact root per scope; no implicit parent expansion. Observations outside scope counted as excluded, not added to inventory.
- I.import. `POST /api/scopes/:id/imports`, `Idempotency-Key` required, printable opaque 16–128 chars scoped to principal and scope. JSON discriminator `{format:"aegis-observations-v1", source:{name,reference}, observedAt, records:[{host,kind,value}]}` or `{format:"sarif-2.1.0", source:{name,reference}, observedAt, log}`. Require timezone-qualified timestamps, validate URI/host/field types, project allowlisted metadata, skip unsupported locations with counts, reject malformed log/envelope as a whole. Only in-scope HTTP(S) locations or host names; render external data as text. `reference` is an inert provider record ID, not a fetch URL. Supported observation kinds in v1: `hostname` and `certificate-name`; both are claims, not live assets. Provided timestamps and source attribution marked imported/unverified. Compute SHA-256 over exact request bytes. Return `{snapshotId,status,accepted,excluded}`; same key+hash returns same result, conflicting hash returns `409`; reject byte/count overage with `413` before write. Missing/unknown scope `404`; malformed `400`; unsupported media type `415`; signed-out/revoked `401`; over quota `429`.
- I.snapshot. Read contract: `{id,scopeId,source:{name,reference},observedAt,importedAt,actor,coverage:{status,accepted,excluded}}`, coverage `complete|partial|unavailable` **for declared collection**, not domain completeness. Import covers supplied records only. `Asset {id,scopeId,kind,key}` and `Observation {assetId,snapshotId,source,observedAt,summary}` separate stable entity from source claim. `Finding {fingerprint,sourceRuleId,location,parameter,severity,summary,observedAt,reviewState}`; fingerprint from structured tuple of scope, producer, rule, canonical location, parameter, not display title. Source rule absent: legacy/unidentified, ineligible for automatic cross-run correlation. Preserve a query parameter name only if validated; retain only the HTTP(S) origin with a root slash, never a non-root path, query values, fragment or URL credentials. Do not merge distinct parameter locations that collapse under redaction; mark uncertain identity instead.
- I.publish. `publishSnapshot(input)` owns validated idempotency reservation, bounded upserts, observation/finding links, counters, and publication event in one D1 batch. No raw R2 write on new path. One unique `(scope,principal,key)` and payload hash; concurrent same-key tests run against D1. Store immutable source records; triage updates separate. If storage fails, surface retryable error; retry same key. No false `completed` on ambiguous response.
- I.read. `GET /api/scopes/:id/snapshots`, `GET /api/snapshots/:id`, `GET /api/snapshots/:id/{observations,findings}?cursor=`, `GET /api/snapshots/:id/compare?baseline=`, `GET /api/snapshots/:id/sarif`. Stable order with ID tiebreak; scoped opaque cursor and limit ≤50. Comparison accepts same scope/source/format; says `first seen`, `still observed`, `not observed` with coverage caveat, never `gone`/`fixed` from missing data. Export labels full snapshot and includes coverage metadata; unrecognized legacy fields not exposed.
- I.triage. `PATCH /api/scopes/:id/findings/:fingerprint {reviewState,version}`. State `unreviewed|needs-review|accepted|dismissed`; no free-form notes in first slice. Version conflict `409`; actor, old/new value, timestamp atomically recorded. Imported severity is source-assessed; no confirmed exploitation label.
- I.legacy. Keep read-only scan history, sanitizing fields. Existing create/retry/callback return `410` with clear replacement message; cancel cannot claim remote stop. Remove dispatch workflow entrypoints and write-capable runner secrets from release/deployment contract; reject independently of UI and credentials. Use compatibility tests and additive migrations; do not delete history or raw artifacts during rollout.
- I.ui. Domain overview with snapshots, coverage and evidence-linked diff; stable same-origin URLs, one selected comparison baseline, clear import validation outcomes. Finding detail opens evidence summary and triage history; SARIF download from selected snapshot. Sample data runs locally, clearly labeled and excluded from real inventory. Signed-out, expired, empty, partial, filtered-empty, unavailable and legacy states distinct. No raw bytes or replay controls.

## §R Research

Verified primary sources 2026-12-11. Tavily keyless search hit shared-IP rate limit; sources retrieved directly.

id|question|finding|source
---|---|---|---
R1|How enforce outbound boundary?|OWASP favors allowlisted destinations when known, validates DNS and discourages following unchecked redirects. For first slice remove outbound target interaction entirely.|[OWASP SSRF prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)
R2|Why retire runner instead of claiming stop or secrecy?|GitHub warns expressions in inline shell can inject script; pin retained actions to full SHAs. API `2026-03-10` documents dispatch `200` with run ID and cancellation `202` Accepted, not completed. Current handler accepts only 201/204 and stores workflow URL; production API version unverified.|[Script injection](https://docs.github.com/en/actions/concepts/security/script-injections), [secure use](https://docs.github.com/en/actions/reference/security/secure-use), [dispatch](https://docs.github.com/en/rest/actions/workflows#create-a-workflow-dispatch-event), [cancel](https://docs.github.com/en/rest/actions/workflow-runs#cancel-a-workflow-run)
R3|What state can transact?|D1 batch is ordered, transactional within D1; row/string/BLOB limit 2,000,000 bytes. DO alarms are at least once; failure retries bounded. Use one bounded database publication; no cross-service transaction promise.|[D1 API](https://developers.cloudflare.com/d1/worker-api/d1-database/#batch), [D1 limits](https://developers.cloudflare.com/d1/platform/limits/), [DO alarms](https://developers.cloudflare.com/durable-objects/api/alarms/)
R4|Can edge binding enforce quotas?|Workers rate limiting approximate, location-local; not durable global quota. Count accepted imports/bytes in D1 for enforced limits.|[Workers rate limiting](https://developers.cloudflare.com/workers/runtime-apis/bindings/rate-limit/)
R5|What do passive sources mean?|CT logs record certificates in public append-only logs, not reachability or domain ownership; RDAP provides registration data, replacing WHOIS. Source-specific coverage/terms still need verification before any hosted integration.|[CT](https://certificate.transparency.dev/howctworks/), [ICANN RDAP](https://www.icann.org/rdap)
R6|How retain finding identity?|SARIF 2.1.0 defines rules, results, automation details and partial fingerprints. Preserve producer `ruleId`, generate stable fingerprint from safe fields; validate export against official schema.|[OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/sarif-v2.1.0-os.html)

## §V Invariants

- V1. No supported code path dispatches a legacy workflow or executes scanners. Create/retry/callback denied through direct API tests with zero GitHub, R2 or DO mutation; retained CI contains no scan `workflow_dispatch`.
- V2. Offline import/run semantics and labels agree: no target or artifact-supplied outbound requests. Optional public-provider release requires fixed provider origins, redirect denial, operator-visible coverage and separate review. Browser plus Workers tests assert no destination fetches during import or report.
- V3. Every API read/write enforces current allowlist for session identity; removed actor denied on next request. Writes require named actor and same-origin session, no legacy shared key. `Cache-Control: private, no-store` for authenticated data/export. Test logout, stale session, other origins and API key.
- V4. Byte cap enforced before JSON parse, even for chunked body with no length; `application/json` media type exact with parameters permitted. Validate all bounds and discriminators before mutation. Oversize Unicode, wrong-shaped JSON, oversize records and wrong-scope constraints checked without resource writes.
- V5. Exactly one published snapshot/event per idempotency key and matching hash. Same body retry converges; different body conflicts; injected D1 failure leaves neither visible snapshot nor counts. Local D1 tests cover race and failed batch, not only memory fake.
- V6. Dedup entity does not discard independent source observations. Stable keys deterministic across snapshots and separate from run IDs. Coverage and source dates/IDs present; excluded/unknown/partial stay visible after ordering or dedup. No inferred live/owned label.
- V7. API, report, SARIF, logs and new persistence contain only projected inert summaries. No request/response bodies, authentication material, raw legacy evidence, URL credentials or query values. Source descriptions/messages default omitted unless explicitly mapped to safe structured fields. Tests with known synthetic secret markers assert absence across surfaces.
- V8. Golden journey below passes in local browser with keyboard; search/loading/filtered-empty/unauthorized states distinct. Scope, source, dates, coverage, counts, and fingerprint shown in output; exports match named snapshot scope. SARIF round-trips projected findings within the allowed subset, preserving the validated parameter name and uncertainty; uncertain fingerprints remain snapshot-local. Reimport coverage describes the supplied export records, not the original collection. Incomplete comparison never calls absence resolved.
- V9. Legacy status never implies remote runner stopped. UI shows import progress/outcome or retryable error without silent double-submit; stale responses cannot replace a newer view, focus stays meaningful on navigation. Compare/share URLs reopen same view with authorized session.
- V10. 10× fixture (2,000 observations across ≥10 snapshots) pages without hidden truncation, gaps, or unbounded reads. Max 50 rows/query page. Proposed per-actor quota 10 accepted imports/hour; workspace quota 50/hour, checked in same D1 write transaction and tested under concurrency. Replays do not consume quota.
- V11. New evidence expires by approved schedule; use bounded purge for new rows, not legacy. On retention failure surface lag; do not show expired evidence in API while awaiting purge. No raw artifacts, import payloads or auth material logged. Existing storage and logs inventory before applying deletion or rotation.
- V12. Frozen install/build/typecheck/Node+Workers/browser fixture/dry-run pass. Advisory exceptions record package, GHSA, runtime reachability, owner and expiry; no unreviewed high/critical. CI scoped permissions and full action SHAs; staging readiness checks expected revision and D1 schema; 403 is not success.
- V13. Migration additive, verified against seeded legacy rows and local backup/restore. Previous **contained** revision can read after migration. Rollback removes new write routes without restoring live dispatch. No network/staging/production acceptance without owner approval.

## Golden analyst walk

Maya owns `example.com` inventory. She opens a labeled local sample without configuring credentials or touching the network. She can read this summary within 60 seconds, then drill to either source record and open the same snapshot from a stable URL. Fixture uses reserved domains and synthetic records; it is not a live observation.

> **example.com · Inventory snapshot · 11 Dec 2026, 10:00 UTC**  
> **2 hostnames observed. 1 first seen.** `docs.example.com` appears in sample certificate metadata; reachability unknown. `www.example.com` was seen in both snapshots.  
> **Coverage: partial.** One out-of-scope name excluded. Absence does not prove an asset was removed.  
> **Needs review:** `missing-content-type-options` on `https://www.example.com/`, imported from sample SARIF. Source severity: low. Evidence: source reported header absent. Review next: verify deployment configuration; retain source rule and observation date.

Finish checklist: first run offers **Open sample** and **Import observations**; sample counts remain separate. Comparison states why counts changed. Finding click exposes source, observation date, review state and safe recommendation before long metadata. Export names snapshot and coverage. Blank state tells user what to import; partial state says what is missing; error state never says “zero findings.” Keyboard can navigate, expand, triage and export with visible focus and no modal trap. No content displayed as trusted HTML.

## §T Tasks

id|status|task|cites
---|---|---|---
T1|x|Contain legacy launch and remove misleading UI; direct API negative tests; owner confirms runner/log inventory before release.|I.legacy,V1,V2,V9,V11
T2|x|Fix identity recheck, no-store and same-origin write gate; keep named actors. Upgrade/triage dependencies, pin CI and verify staging readiness contract.|I.read,I.triage,V3,V12,V13
T3|x|Build local golden sample and additive D1 scopes/snapshots/observations/findings; rehearsal proves legacy reads and contained rollback.|I.scope,I.snapshot,I.ui,V6,V8,V13
T4|x|Ship bounded offline observation/SARIF import; move write sequencing into publishSnapshot; real D1 fault, quota and concurrency cases.|I.import,I.publish,V2,V4,V5,V6,V7,V10
T5|x|Ship paginated inventory, evidence-linked compare, triage history, safe SARIF; browser walk partial/empty/stale cases and read exported artifact.|I.read,I.triage,I.ui,V6,V7,V8,V9,V10
T6|~|Prove retention/purge and readiness with seeded data, then release defensive slice only after owner gate.|I.legacy,I.snapshot,V11,V12,V13

## §B Known regressions to prevent

id|date|cause|fix
---|---|---|---
B1|2026-12-11|Recorded URL selection and runner entry point differ; UI confirmation cannot control egress.|V1,V2
B2|2026-12-11|Cancel/timeout alter local state without remote stop.|V1,V9
B3|2026-12-11|Callback credential consumed before body validation and result persistence; existing test confirms permanent loss after malformed upload.|V4,V5
B4|2026-12-11|Separate writes publish results, status and events out of step.|V5,V6
B5|2026-12-11|Allowlist removal does not revoke existing session; raw evidence not projected before storage or export.|V3,V7,V11
B6|2026-12-11|Deploy health treats 403 as success and never checks revision or D1 readiness.|V12

## §? Owner decisions

- Shared single workspace or tenant isolation? Recommend single workspace for first slice; do not onboard unrelated teams without isolation review.
- Which public metadata provider and terms? Recommend RDAP registration metadata after offline slice; CT search only via approved, documented provider. No auto-fetch in current plan.
- Approve proposed retention and audit event schedule? Recommend 90/180 days for new data, separate legacy inventory and deletion sign-off.
- Which staging deployment is authorized? Recommend isolated bindings and fixture-only acceptance; no production changes from audit.
