// V2,V8,V9: built dashboard, local API + migrated D1 + synthetic session. No external target.
import { chromium } from "playwright";
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";
import { readFileSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createServer } from "node:net";
const dir = mkdtempSync(join(tmpdir(), "aegis-browser-")),
  cli = "node_modules/wrangler/bin/wrangler.js";
const socket = createServer();
await new Promise((r) => socket.listen(0, "127.0.0.1", r));
const port = socket.address().port;
await new Promise((r) => socket.close(r));
const origin = `http://127.0.0.1:${port}`;
const token = randomBytes(32).toString("base64url"),
  hash = createHash("sha256").update(token).digest("hex");
const wrangler = (args) =>
  execFileSync(process.execPath, [cli, ...args], {
    stdio: "pipe",
    env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
  });
let server, browser;
try {
  const config = join(dir, "wrangler.json");
  writeFileSync(
    config,
    JSON.stringify({
      name: "aegis-browser",
      main: resolve("src/index.ts"),
      compatibility_date: "2026-08-22",
      assets: {
        directory: resolve("dist"),
        binding: "ASSETS",
        run_worker_first: true,
      },
      d1_databases: [
        {
          binding: "AEGIS_DB",
          migrations_dir: resolve("migrations"),
          database_name: "aegis",
          database_id: "00000000-0000-4000-8000-000000000001",
        },
      ],
      vars: {
        AEGIS_ORIGIN: origin,
        AEGIS_ROOTS: "example.com",
        AEGIS_ALLOWED_EMAILS: "test@example.com",
        RELEASE_REVISION: "fixture",
      },
    }),
  );
  wrangler([
    "d1",
    "migrations",
    "apply",
    "AEGIS_DB",
    "--config",
    config,
    "--local",
    "--persist-to",
    dir,
  ]);
  wrangler([
    "d1",
    "execute",
    "AEGIS_DB",
    "--config",
    config,
    "--local",
    "--persist-to",
    dir,
    "--command",
    `INSERT INTO sessions VALUES('${hash}','test@example.com',${Date.now()},${Date.now() + 600000})`,
  ]);
  server = spawn(
    process.execPath,
    [
      cli,
      "dev",
      "--config",
      config,
      "--local",
      "--ip",
      "127.0.0.1",
      "--port",
      String(port),
      "--persist-to",
      dir,
    ],
    {
      stdio: "ignore",
      detached: true,
      env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
    },
  );
  let ready = false;
  for (let i = 0; i < 100; i++) {
    try {
      ready = (await fetch(origin + "/api/ready")).ok;
    } catch {}
    if (ready) break;
    await new Promise((r) => setTimeout(r, 200));
  }
  assert.ok(ready, "local workerd readiness");
  browser = await chromium.launch();
  const ctx = await browser.newContext();
  const external = [];
  await ctx.route("**/*", (route) => {
    const u = new URL(route.request().url());
    if (u.origin === origin || u.protocol === "blob:") return route.continue();
    external.push(u.origin);
    return route.abort();
  });
  const p = await ctx.newPage();
  p.setDefaultTimeout(8000);
  await p.goto(origin);
  await p.getByText("Import observations · sign in").waitFor();
  await p.getByRole("link", { name: "Open sample" }).click();
  await p.getByText("2 hostnames observed. 1 first seen.").waitFor();
  const detail = p.getByText("Needs review · missing-content-type-options");
  await detail.focus();
  await p.keyboard.press("Enter");
  await p.getByRole("button", { name: "Save review" }).click();
  await p.getByText("Review saved.").waitFor();
  await p.route(origin + "/fixture-session", (route) =>
    route.fulfill({
      status: 200,
      body: "fixture",
      headers: {
        "Set-Cookie": `__Host-aegis_session=${token}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      },
    }),
  );
  await p.goto(origin + "/fixture-session");
  await p.goto(origin);
  await p.getByLabel("Approved root domain").fill("example.com");
  await p.getByRole("button", { name: "Enroll domain" }).click();
  await p.getByText("No snapshots yet.", { exact: false }).waitFor();
  const scopeUrl = p.url();
  const source = { name: "fixture", reference: "cert-01" },
    observedAt = "2026-12-11T10:00:00Z";
  async function upload(body) {
    await p.getByLabel("JSON envelope").setInputFiles({
      name: "import.json",
      mimeType: "application/json",
      buffer: Buffer.from(JSON.stringify(body)),
    });
    await p
      .getByRole("button", { name: "Import observations", exact: true })
      .click();
    await p.getByText("Download full snapshot SARIF").waitFor();
    return p.url();
  }
  const record = (host) => ({ kind: "certificate-name", host, value: host });
  const obs = {
    format: "aegis-observations-v1",
    source,
    observedAt,
    records: [record("www.example.com")],
  };
  const base = new URL(await upload(obs)).searchParams.get("snapshot");
  await p.goto(scopeUrl);
  await upload({
    ...obs,
    source: { ...source, reference: "cert-02" },
    records: [
      ...obs.records,
      record("docs.example.com"),
      record("external.invalid"),
    ],
  });
  await p.getByLabel("Baseline snapshot").selectOption(base);
  await p.getByRole("button", { name: "Compare", exact: true }).click();
  await p.getByText("first seen · docs.example.com").waitFor();
  await p.reload();
  await p.getByText("still observed · www.example.com").waitFor();
  await p.goto(scopeUrl);
  await upload({
    format: "sarif-2.1.0",
    source: { name: "fixture", reference: "sarif-01" },
    observedAt,
    log: {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "fixture" } },
          results: [
            {
              ruleId: "missing-header",
              message: { text: "SECRET-MARKER" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: {
                      uri: "https://example.com/PRIVATE-PATH?q=SECRET-MARKER",
                    },
                  },
                },
              ],
            },
          ],
        },
      ],
    },
  });
  const f = p.getByText("missing-header · https://example.com/");
  await f.focus();
  await p.keyboard.press("Enter");
  await p.getByLabel("Review state").selectOption("needs-review");
  await p.getByRole("button", { name: "Save review" }).click();
  await p.getByText("unreviewed to needs-review", { exact: false }).waitFor();
  const wait = p.waitForEvent("download");
  await p.getByText("Download full snapshot SARIF").click();
  const bytes = readFileSync(await (await wait).path(), "utf8");
  assert.doesNotMatch(bytes, /SECRET-MARKER|PRIVATE-PATH/);
  const log = JSON.parse(bytes);
  assert.equal(log.runs[0].results[0].ruleId, "missing-header");
  assert.deepEqual(log.runs[0].results[0].properties, {
    "aegis/uncertain": true,
    "aegis/parameter": "q",
  });
  assert.equal(log.runs[0].properties.exportScope, "full snapshot");
  const file = join(dir, "report.json");
  writeFileSync(file, bytes);
  execFileSync("python3", [
    "-c",
    "import json,jsonschema,sys; jsonschema.Draft7Validator(json.load(open('test/fixtures/sarif-schema-2.1.0.json'))).validate(json.load(open(sys.argv[1])))",
    file,
  ]);
  await p.getByLabel("Filter loaded evidence").fill("no matches");
  await p.getByText("No loaded evidence matches.").waitFor();
  assert.deepEqual(external, []);
  console.log(
    "PASS sample, signed-in import, coverage, stable compare, keyboard triage, filtered-empty, schema-valid download, no destination egress",
  );
} finally {
  await browser?.close();
  if (server?.pid) {
    try {
      process.kill(-server.pid, "SIGTERM");
    } catch {}
  }
  rmSync(dir, { recursive: true, force: true });
}
