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
    "INSERT INTO scans(id,target,phase,status,created_at,updated_at,error) VALUES('legacy-timeout','https://user:SECRET-TARGET@example.com','explore','failed','2026-12-11T10:00:00Z','2026-12-11T10:00:00Z','timeout'),('legacy-cancelled','https://user:SECRET-TARGET@example.com','invasion','cancelled','2026-12-11T10:00:00Z','2026-12-11T10:00:00Z','timeout'),('legacy-failed','https://user:SECRET-TARGET@example.com','explore','failed','2026-12-11T10:00:00Z','2026-12-11T10:00:00Z','SECRET-FAIL-ERROR')",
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
  const cert2 = new URL(await upload({
    ...obs,
    source: { ...source, reference: "cert-02" },
    records: [
      ...obs.records,
      record("docs.example.com"),
      record("external.invalid"),
    ],
  })).searchParams.get("snapshot");
  await p.getByLabel("Baseline snapshot").selectOption(base);
  await p.getByRole("button", { name: "Compare", exact: true }).click();
  await p.getByText("first seen · docs.example.com").waitFor();
  await p.reload();
  await p.getByText("still observed · www.example.com").waitFor();
  await p.goto(scopeUrl);
  const sarifSnapshot = new URL(await upload({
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
  })).searchParams.get("snapshot");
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
  await p.goto(origin + "/?legacy=1");
  await p.getByText("local timeout recorded").waitFor();
  await p.getByText("local cancellation").waitFor();
  await p.getByText("termination unknown").first().waitFor();
  const body = await p.locator("body").innerText();
  assert.ok(!body.includes("SECRET-TARGET"));
  assert.ok(!body.includes("SECRET-CANCEL-ERROR"));
  assert.ok(!body.includes("SECRET-FAIL-ERROR"));
  await p.goto(scopeUrl);
  await p.getByLabel("Producer").selectOption("dnsx");
  await p.getByLabel("Source reference").fill("dns-01");
  await p.getByLabel("Observed at").fill("2026-12-11T10:00:00Z");
  await p.getByLabel("Native report file").setInputFiles({
    name: "dnsx.jsonl",
    mimeType: "application/json",
    buffer: Buffer.from(
      [
        '{"host":"v6.example.com","aaaa":["2001:db8::1"]}',
        '{"host":"both.example.com","a":["192.0.2.1"],"aaaa":["2001:db8::2"]}',
        '{"host":"alias.example.com","cname":["target.example.com"]}',
        '{"host":"external.invalid","a":["192.0.2.9"]}',
      ].join("\n") + "\n",
    ),
  });
  await p.getByRole("button", { name: "Review native report" }).click();
  await p.getByText(/IPv6-only 1/).waitFor();
  await p.getByText(/no address evidence 1/).waitFor();
  await p.getByText(/excluded 1/).waitFor();
  await p.getByRole("button", { name: "Publish supported records" }).click();
  await p.getByText("Download full snapshot SARIF").waitFor();
  await p.goto(scopeUrl);
  await p.getByLabel("Producer").selectOption("subfinder");
  await p.getByLabel("Source reference").fill("bad-01");
  await p.getByLabel("Observed at").fill("2026-12-11T10:00:00Z");
  await p.getByLabel("Native report file").setInputFiles({
    name: "subfinder-bad.jsonl",
    mimeType: "application/json",
    buffer: Buffer.from('{"host":"www.example.com"}\n{bad\n'),
  });
  await p.getByRole("button", { name: "Review native report" }).click();
  await p
    .getByText("Defects: nothing was published", { exact: false })
    .waitFor();
  assert.equal(
    await p.getByRole("button", { name: "Publish supported records" }).isDisabled(),
    true,
  );
  assert.ok(p.url().includes("scope="));
  await p.goto(scopeUrl);
  await p.locator("summary").filter({hasText:"Host timeline"}).first().click();
  await p.getByLabel("Host").fill("www.example.com");
  await p.getByRole("button", { name: "Show host history" }).click();
  await p.getByText("Accepted record #1", { exact: false }).first().waitFor();
  await p.getByText("cert-01", { exact: false }).first().waitFor();
  await p.reload();
  await p.locator("summary").filter({hasText:"Host timeline"}).first().click();
  await p.getByLabel("Host").fill("docs.example.com");
  await p.getByRole("button", { name: "Show host history" }).click();
  await p.getByText("First seen in loaded history").waitFor();
  await p.getByText("cert-02", { exact: false }).first().waitFor();
  await p.goto(scopeUrl);
  const blueReport = new URL(await upload({
    format: "sarif-2.1.0",
    source: { name: "fixture", reference: "sarif-blue-01" },
    observedAt,
    log: {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "fixture" } },
          results: [
            {
              ruleId: "missing-header",
              level: "error",
              message: { text: "Operator-owned fixture finding." },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "https://example.com/" },
                  },
                },
              ],
            },
          ],
        },
      ],
    },
  })).searchParams.get("snapshot");
  await p.goto(scopeUrl);
  await p.getByRole("link", { name: "Blue Team review and registration" }).click();
  await p.getByText("Blue Team review approval").waitFor();
  await p.getByLabel("Inventory snapshot").selectOption(cert2);
  await p.getByLabel("SARIF report snapshot").selectOption(blueReport);
  await p.getByLabel(/Optional advisory mappings/).fill("fixture,missing-header,CVE-2026-1234");
  await p.getByRole("checkbox").check();
  await p.getByRole("button", { name: "Approve selected pair" }).focus();
  await p.keyboard.press("Enter");
  await p.getByText("Currently approved pair").waitFor();
  await p.locator("summary", { hasText: "#0 ·" }).click();
  await p.getByText("Advisory candidate: CVE-2026-1234", { exact: false }).first().waitFor();
  await p.getByText("Matched inventory host: no exact match in supplied inventory.").waitFor();
  await p.getByLabel("Remediation state #0").selectOption("in-progress");
  await p.getByLabel("Evidence ID #0 (not a URL)").fill("ticket-42");
  await p.getByRole("button", { name: "Save remediation" }).click();
  await p.waitForTimeout(500);
  await p.reload();
  await p.getByText("Currently approved pair").waitFor();
  await p.locator("summary", { hasText: "#0 ·" }).click();
  await p.getByText("Remediation: in-progress · version 1", { exact: false }).waitFor();
  await p.getByRole("button", { name: "Read remediation history" }).click();
  await p.getByText("Version 1 · in-progress · evidence ID ticket-42", { exact: false }).waitFor();
  await p.getByRole("button", { name: "Revoke review approval" }).click();
  await p.waitForTimeout(500);
  await p.reload();
  await p.getByRole("button", { name: "Approve selected pair" }).waitFor();
  await p.getByText("blue-revoked", { exact: false }).waitFor();
  await p.getByText("Provider terms gate: blocked.", { exact: false }).waitFor();
  assert.equal(await p.getByRole("button", { name: "Approve registration permission" }).count(), 0);
  assert.ok(!(await p.locator("body").innerText()).includes("SECRET-MARKER"));
  assert.deepEqual(external, []);
  console.log(
    "PASS sample, signed-in import, coverage, stable compare, keyboard triage, filtered-empty, schema-valid download, legacy history, native report, defect rejection, host timeline, no destination egress",
  );
} finally {
  try {
    await browser?.close();
  } catch {}
  if (server?.pid) {
    if (process.platform === "win32") {
      try {
        execFileSync("taskkill", ["/pid", String(server.pid), "/T", "/F"], {
          stdio: "ignore",
        });
      } catch {}
    } else {
      try {
        process.kill(-server.pid, "SIGTERM");
      } catch {}
    }
  }
  try {
    rmSync(dir, { recursive: true, force: true });
  } catch {
    await new Promise((r) => setTimeout(r, 500));
    try {
      rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}
