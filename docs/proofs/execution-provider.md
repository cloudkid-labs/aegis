# Execution provider configuration — proof

Scope: `src/config/execution-provider.ts` (new), `src/config/execution-provider.test.ts` (new),
`README.md` (section added), this file (new).

The module models which compute provider runs Aegis verification and maintenance jobs
(static build, type check, unit tests, browser regression). It is configuration modelling only.

## Repository state verified before editing

```
$ git status --porcelain=v1 -b
## improve/aegis-main-privacy
?? src/client/account.browser.mjs

$ git log --oneline -3
61520ef Merge pull request #19 from cloudkid-labs/Codex/finding-proof
88ed583 fix: keep proof exchanges intact unless the callback budget forces a clip
64e781f feat: replayable proof on findings, non-destructive guardrails
```

Branch `improve/aegis-main-privacy`, HEAD `61520ef` (matches `origin/main`).
`node_modules` was already present, so no dependency install was run and no lockfile was touched.

## Commands run

Every command was a single terminal invocation with an explicit working directory
`D:/SourceCode/GitHub/cloudkid-labs/aegis-main-privacy`. No inline `node -e` / `python -e`
parsing, no `execute_code`.

```
node node_modules/vitest/vitest.mjs run src/config
npx tsc --noEmit
grep -nEi "fetch|xmlhttprequest|websocket|child_process|exec\(|spawn\(|docker|process\.env" src/config/execution-provider.ts
grep -nE "^import|require\(" src/config/execution-provider.ts
```

## RED — before implementation (test file present, module absent)

```
 ❯ |node| src/config/execution-provider.test.ts (0 test)

⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯ Failed Suites 1 ⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯
 FAIL  |node| src/config/execution-provider.test.ts [ src/config/execution-provider.test.ts ]
Error: Cannot find module './execution-provider' imported from
D:/SourceCode/GitHub/cloudkid-labs/aegis-main-privacy/src/config/execution-provider.test.ts

 Test Files  1 failed (1)
      Tests  no tests
```

RED: **1 failed suite, 0 tests collected.**

## Intermediate RED — one genuine behaviour failure after first implementation

```
 ❯ |node| src/config/execution-provider.test.ts (33 tests | 1 failed) 21ms
     × falls back to github-actions for a non-string provider value

AssertionError: expected 'no provider configured; defaulting to…' to be 'unknown provider requested; falling b…'
Expected: "unknown provider requested; falling back to github-actions"
Received: "no provider configured; defaulting to github-actions"

 Test Files  1 failed (1)
      Tests  1 failed | 32 passed (33)
```

Cause: a present-but-non-string `provider` value was classified as "not configured".
The resolver now treats only an absent or blank string as unconfigured; any other
unrecognised value reports `REASON_UNKNOWN_PROVIDER`.

## GREEN — after implementation

```
 RUN  v4.1.12 D:/SourceCode/GitHub/cloudkid-labs/aegis-main-privacy

 Test Files  1 passed (1)
      Tests  33 passed (33)
   Duration  380ms
```

GREEN: **33 passed, 0 failed, 1 suite.**

Type check:

```
$ npx tsc --noEmit
(no output, exit code 0)
```

## Static guards

```
$ grep -nEi "fetch|xmlhttprequest|websocket|child_process|exec\(|spawn\(|docker|process\.env" src/config/execution-provider.ts
GUARD CLEAN: no forbidden token in module source

$ grep -nE "^import|require\(" src/config/execution-provider.ts
NO IMPORTS AT ALL (dependency-free)
```

The same token list is asserted from inside the test suite
(`execution-provider module — static safety guard`), which reads the module source text
at run time. Note the test file itself does contain the literal strings `child_process`
and `exec(` — they appear only inside the forbidden-token array of the guard test, never
as executable calls.

## Validation examples

### Container image references — accepted

| Reference | Result |
|-----------|--------|
| `alpine:3.20` | accepted |
| `aegis` | accepted |
| `ghcr.io/cloudkid-labs/aegis-verifier:1.2.3` | accepted |
| `ghcr.io/cloudkid-labs/aegis-verifier` | accepted |
| `localhost:5000/aegis:latest` | accepted |
| `registry.example.com:5000/org/name` | accepted |
| `ghcr.io/cloudkid-labs/aegis-verifier@sha256:<64 hex>` | accepted |
| `aegis@sha256:<64 hex>` | accepted |

### Container image references — rejected

| Reference | Reason constant |
|-----------|-----------------|
| `alpine:3.20;id` | `IMAGE_REASON_METACHARACTER` |
| ``alpine`id` `` | `IMAGE_REASON_METACHARACTER` |
| `alpine$(id)` | `IMAGE_REASON_METACHARACTER` |
| `alpine|id` | `IMAGE_REASON_METACHARACTER` |
| `alpine&&id` | `IMAGE_REASON_METACHARACTER` |
| `alpine>out` | `IMAGE_REASON_METACHARACTER` |
| `alpine :3.20` | `IMAGE_REASON_WHITESPACE` |
| `alpine\n` | `IMAGE_REASON_WHITESPACE` |
| `Ghcr.io/Cloudkid/Aegis:1.0` | `IMAGE_REASON_UPPERCASE` |
| `ALPINE:3.20` | `IMAGE_REASON_UPPERCASE` |
| `aegis@sha256:<64 uppercase hex>` | `IMAGE_REASON_UPPERCASE` |
| `../../etc/passwd` | `IMAGE_REASON_TRAVERSAL` |
| `ghcr.io/../../etc/passwd` | `IMAGE_REASON_TRAVERSAL` |
| `aegis/..` | `IMAGE_REASON_TRAVERSAL` |
| `aegis/./x` | `IMAGE_REASON_TRAVERSAL` |
| `--privileged` | `IMAGE_REASON_OPTION_LIKE` |
| `-v` | `IMAGE_REASON_OPTION_LIKE` |
| `--rm` | `IMAGE_REASON_OPTION_LIKE` |
| `-` | `IMAGE_REASON_OPTION_LIKE` |
| `""` | `IMAGE_REASON_EMPTY` |
| `"a".repeat(256)` | `IMAGE_REASON_TOO_LONG` |
| `undefined`, `null`, `42`, `{}`, `[]` | `IMAGE_REASON_NOT_STRING` |
| `/alpine`, `alpine/`, `alpine::3.20`, `alpine:`, `alpine@sha256:abc`, `alpine@md5:<32 hex>`, `alpine:3.20@sha256:<64 hex>`, `ghcr.io//aegis`, `alpine:3.20:1`, `.alpine`, `alpine.` | `IMAGE_REASON_SHAPE` |

### Resource ceilings

| Input | Result |
|-------|--------|
| `{ cpu: 2, memoryMb: 4096, diskGb: 12 }` | accepted (exactly the ceilings) |
| `{ cpu: 1, memoryMb: 1024, diskGb: 4 }` | accepted |
| `{ cpu: "2", memoryMb: "4096", diskGb: "12" }` | accepted (env-like digit strings) |
| `{ cpu: 3, memoryMb: 4096, diskGb: 12 }` | rejected — `cpu` exceeds maximum of 2 |
| `{ cpu: 2, memoryMb: 4097, diskGb: 12 }` | rejected — `memoryMb` exceeds maximum of 4096 |
| `{ cpu: 2, memoryMb: 4096, diskGb: 13 }` | rejected — `diskGb` exceeds maximum of 12 |
| `{ cpu: "3", memoryMb: "4096", diskGb: "12" }` | rejected — no silent truncation |
| `{ cpu: 64, memoryMb: 65536, diskGb: 512 }` | rejected |
| `1.5`, `0`, `-2`, `NaN`, `Infinity`, `"2.5"`, `"two"`, `true`, missing field, `null` field, non-object input | rejected |

Values above a ceiling are rejected outright; the resolver falls back to the documented
ceiling and disables the provider with `REASON_RESOURCES_INVALID` rather than truncating
the requested value.

### Fail-closed provider resolution

| Input `provider` | Resolved provider | Enabled | Reason |
|------------------|-------------------|---------|--------|
| absent, `{}`, `null`, `"not-a-record"`, `42` | `github-actions` | true | `REASON_DEFAULT_PROVIDER` |
| `""`, `"   "` | `github-actions` | true | `REASON_DEFAULT_PROVIDER` |
| `"aws-lambda"`, `"AGENT37-CONTAINER"`, `"github_actions"`, `"local"` | `github-actions` | true | `REASON_UNKNOWN_PROVIDER` |
| `42`, `true`, `null`, `{...}`, `[...]` | `github-actions` | true | `REASON_UNKNOWN_PROVIDER` |
| `"github-actions"` | `github-actions` | true | `REASON_PROVIDER_SELECTED` |
| `"agent37-container"` with `enabled` absent / `false` / `"false"` / `"1"` / `"yes"` / `"on"` / `1` / `0` / `null` / `{}` | `agent37-container` | **false** | `REASON_AGENT37_NOT_ENABLED` |
| `"agent37-container"` + `enabled: true` + valid image + valid ceiling | `agent37-container` | true | `REASON_PROVIDER_SELECTED` |
| `"agent37-container"` + `enabled: true` + no image | `agent37-container` | **false** | `REASON_AGENT37_IMAGE_MISSING` |
| `"agent37-container"` + `enabled: true` + invalid image | `agent37-container` | **false** | `REASON_AGENT37_IMAGE_INVALID` (+ detail) |

## Describe output shape

`describeExecutionProvider` returns exactly these keys, all JSON-serialisable:

```
provider, enabled, reason, label, containerImage, limits { cpu, memoryMb, diskGb, timeoutSeconds }, ceilings { cpu, memoryMb, diskGb }
```

`JSON.parse(JSON.stringify(description))` round-trips equal to the original. The key list and
the serialised body are both asserted to match no `/token|secret|password|credential|api[_-]?key|authorization|bearer|cookie/i`.

## Limitations

- **No remote provisioning.** No instance, container, runner or queue was created.
- **No container runtime.** No Docker or other container client is present or invoked.
- **No network.** No request of any kind was made during development or verification.
- **No deployment.** Nothing was built, published or deployed.
- **No wiring into the running app.** The module is imported by nothing but its own test.
  `src/index.ts`, `src/server/api.ts` and the pages were not touched.
- **No credential access.** The module takes its entire input as a function argument and
  reads no ambient environment.
- **No execution.** Nothing dispatches, schedules or enqueues a verification job in this change.
- **No dependency changes.** No new packages; `package.json` and `yarn.lock` are untouched.
- **No commits.** Nothing was staged, committed or pushed.
