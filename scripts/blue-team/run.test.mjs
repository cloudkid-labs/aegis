import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs/promises";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { WEB_PORTS, isWebPort, runScan } from "./run.mjs";
import { project } from "../../src/inventory/input.ts";

const servers = [];
const tempDirs = [];

afterEach(async () => {
  while (servers.length) {
    const server = servers.pop();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));
  }
  while (tempDirs.length) {
    const dir = tempDirs.pop();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

async function tempDir() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "aegis-blue-run-"));
  tempDirs.push(dir);
  return dir;
}

function startFixture() {
  return new Promise((resolve) => {
    const hits = [];
    const server = http.createServer((req, res) => {
      hits.push({ method: req.method, url: req.url, host: req.headers.host, headers: req.headers });
      if (req.url === "/") {
        res.writeHead(200, {
          "content-type": "text/html; charset=utf-8",
          server: "TestServer/1.2.3 SYNTHETIC_SERVER_SECRET",
          "x-powered-by": "MockLang/4.5.6 SYNTHETIC_POWERED_SECRET",
          "set-cookie": ["session=SYNTHETIC_COOKIE_SECRET; Path=/"],
        });
        res.end(
          '<!doctype html><html><body>SYNTHETIC_BODY_SECRET' +
            '<a href="/page2">next</a>' +
            '<a href="/page2?token=SYNTHETIC_QUERY_MARKER">dup</a>' +
            '<a href="/go-off">redirect</a>' +
            '<a href="http://evil.example.test/secret">external</a>' +
            "</body></html>",
        );
        return;
      }
      if (req.url === "/page2") {
        res.writeHead(200, { "content-type": "text/html" });
        res.end('<html><body>page2 SYNTHETIC_BODY_SECRET<a href="/">home</a></body></html>');
        return;
      }
      if (req.url === "/go-off") {
        res.writeHead(302, { location: "http://evil.example.test/secret" });
        res.end();
        return;
      }
      if (req.url === "/.env") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end("APP_KEY=SYNTHETIC_ENV_SECRET\nDB_PASSWORD=SYNTHETIC_ENV_SECRET_2\n");
        return;
      }
      res.writeHead(404, { "content-type": "text/plain" });
      res.end("not found");
    });
    servers.push(server);
    server.listen(0, "127.0.0.1", () => resolve({ port: server.address().port, hits }));
  });
}

function fixtureResolver(calls) {
  return async (host) => {
    calls.push(host);
    if (host === "lab.example.test") return ["127.0.0.1"];
    if (host === "evil.example.test") return ["127.0.0.1"];
    return [];
  };
}

describe("blue team local assessment refusal and output safety", () => {
  it("refuses missing/invalid authorization before resolver, network or writes", async () => {
    const work = await tempDir();
    const cases = [
      [{ target: "lab.example.test", authorizedBy: "Alice", confirmAuthorized: false }],
      [{ target: "lab.example.test", authorizedBy: "Alice" }],
      [{ target: "lab.example.test", authorizedBy: "", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "   ", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "Alice\nBob", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "Alice\u0000", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "x".repeat(121), confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "\u200b", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "Alice\u200b", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "Alice\u00ad", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "Alice\u202e", confirmAuthorized: true }],
      [{ target: "lab.example.test", authorizedBy: "\ufeff", confirmAuthorized: true }],
    ];
    for (let index = 0; index < cases.length; index++) {
      const calls = [];
      const outDir = path.join(work, `refused-${index}`);
      await expect(
        runScan({
          ...cases[index][0],
          allowPrivate: true,
          resolver: fixtureResolver(calls),
          outDir,
        }),
      ).rejects.toThrow(/authorization|authorized-by|--confirm-authorized/i);
      expect(calls, `case ${index}`).toHaveLength(0);
      await expect(fs.stat(outDir)).rejects.toMatchObject({ code: "ENOENT" });
    }
  });

  it("rejects invalid targets before any resolver or network call and never writes", async () => {
    const work = await tempDir();
    const targets = [
      "https://example.com",
      "example.com/path",
      "user:pass@example.com",
      "*.example.com",
      "127.0.0.1",
      "::1",
      "localhost",
      "co.uk",
      "com.au",
      "github.io",
      "example.com:8443",
    ];
    for (let index = 0; index < targets.length; index++) {
      const calls = [];
      const outDir = path.join(work, `target-${index}`);
      await expect(
        runScan({
          target: targets[index],
          authorizedBy: "Alice",
          confirmAuthorized: true,
          allowPrivate: true,
          resolver: fixtureResolver(calls),
          outDir,
        }),
        targets[index],
      ).rejects.toThrow();
      expect(calls, targets[index]).toHaveLength(0);
      await expect(fs.stat(outDir)).rejects.toMatchObject({ code: "ENOENT" });
    }
  });

  it("fails on a non-empty output directory before any resolver or network call", async () => {
    const work = await tempDir();
    const outDir = path.join(work, "existing");
    await fs.mkdir(outDir);
    await fs.writeFile(path.join(outDir, "keep.txt"), "existing file", "utf8");
    const calls = [];
    await expect(
      runScan({
        target: "lab.example.test",
        authorizedBy: "Alice",
        confirmAuthorized: true,
        allowPrivate: true,
        resolver: fixtureResolver(calls),
        outDir,
      }),
    ).rejects.toThrow(/not empty/);
    expect(calls).toHaveLength(0);
    expect(await fs.readdir(outDir)).toEqual(["keep.txt"]);
    expect(await fs.readFile(path.join(outDir, "keep.txt"), "utf8")).toBe("existing file");
  });
});

describe("blue team local loopback fixture scan", () => {
  it("enumerates, scans ports, crawls scope-only, reports actionable findings and exports Aegis envelopes", async () => {
    const { port, hits } = await startFixture();
    const work = await tempDir();
    const outDir = path.join(work, "blue-team-report");
    const resolverCalls = [];
    const notes = [];
    const result = await runScan({
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      outDir,
      ports: [port],
      seedUrls: [`http://lab.example.test:${port}/?token=SYNTHETIC_QUERY_MARKER`],
      resolver: fixtureResolver(resolverCalls),
      maxPages: 10,
      maxDepth: 2,
      delayMs: 0,
      maxRequests: 100,
      requestTimeoutMs: 1000,
      portTimeoutMs: 300,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
      scanId: "bt-fixture-test",
      inspectTls: async () => {
        notes.push("tls");
        return { connected: false, reason: "not-used" };
      },
    });

    expect(result.scanId).toBe("bt-fixture-test");
    expect(result.files).toBeTruthy();
    const report = result.report;
    expect(report.coverage.status).toBe("complete");
    expect(report.target).toEqual({ root: "lab.example.test", allowPrivate: true });
    expect(report.authorization.authorizedBy).toBe("Alice Tester");
    expect(report.authorization.attestation).toContain("authorization");
    expect(report.assets.hosts).toEqual(["lab.example.test"]);
    expect(report.assets.openPorts).toEqual([{ host: "lab.example.test", port, service: "unknown" }]);
    expect(report.assets.pages.map((page) => page.url).sort()).toEqual([
      `http://lab.example.test:${port}/`,
      `http://lab.example.test:${port}/page2`,
    ]);
    expect(report.coverage.excludedLinks).toBeGreaterThanOrEqual(1);
    expect(report.coverage.excludedRedirects).toBeGreaterThanOrEqual(1);

    const ruleIds = new Set(report.findings.map((finding) => finding.ruleId));
    for (const expected of [
      "missing-content-security-policy",
      "missing-x-content-type-options",
      "missing-frame-options",
      "missing-referrer-policy",
      "cookie-missing-secure",
      "cookie-missing-httponly",
      "cookie-missing-samesite",
      "version-disclosure",
      "exposed-env-file",
    ]) {
      expect(ruleIds, expected).toContain(expected);
    }
    expect(ruleIds.has("exposed-git-metadata")).toBe(false);
    expect(ruleIds.has("exposed-actuator-env")).toBe(false);
    // Origin-level HTTP findings are deduplicated across the two crawled pages.
    expect(report.findings.filter((finding) => finding.ruleId === "missing-content-security-policy")).toHaveLength(1);
    expect(report.findings.filter((finding) => finding.ruleId === "missing-frame-options")).toHaveLength(1);
    expect(report.findings.filter((finding) => finding.ruleId === "cookie-missing-secure")).toHaveLength(1);
    expect(report.findings.filter((finding) => finding.ruleId === "version-disclosure")).toHaveLength(1);
    const versionFinding = report.findings.find((finding) => finding.ruleId === "version-disclosure");
    expect(versionFinding.evidence).toContain("TestServer/1.2.3");
    expect(versionFinding.evidence).toContain("MockLang/4.5.6");
    expect(JSON.stringify(result)).not.toContain("SYNTHETIC_SERVER_SECRET");
    expect(JSON.stringify(result)).not.toContain("SYNTHETIC_POWERED_SECRET");
    const envFinding = report.findings.find((finding) => finding.ruleId === "exposed-env-file");
    expect(envFinding.severity).toBe("critical");
    expect(envFinding.remediation.length).toBeGreaterThan(20);
    expect(envFinding.verification.length).toBeGreaterThan(10);

    expect(resolverCalls).not.toContain("evil.example.test");
    expect(hits.some((hit) => hit.url === "/secret")).toBe(false);
    for (const hit of hits) {
      expect(["GET", "HEAD"]).toContain(hit.method);
      expect(hit.url).not.toContain("SYNTHETIC_QUERY_MARKER");
      expect(hit.headers.authorization).toBeUndefined();
      expect(hit.headers.cookie).toBeUndefined();
    }
    expect(hits.some((hit) => hit.url === "/.env")).toBe(true);
    expect(hits.some((hit) => hit.url === "/")).toBe(true);

    const files = result.files;
    const markdown = await fs.readFile(files.markdown, "utf8");
    const reportJsonText = await fs.readFile(files.json, "utf8");
    const sarifText = await fs.readFile(files.sarif, "utf8");
    const observationsText = await fs.readFile(files.observations, "utf8");
    const allOutput = [markdown, reportJsonText, sarifText, observationsText].join("\n");
    for (const marker of [
      "SYNTHETIC_QUERY_MARKER",
      "SYNTHETIC_COOKIE_SECRET",
      "SYNTHETIC_BODY_SECRET",
      "SYNTHETIC_ENV_SECRET",
      "SYNTHETIC_ENV_SECRET_2",
      "SYNTHETIC_SERVER_SECRET",
      "SYNTHETIC_POWERED_SECRET",
      "APP_KEY=",
      "DB_PASSWORD=",
      "session=",
      "evil.example.test",
    ]) {
      expect(allOutput, marker).not.toContain(marker);
    }
    expect(Buffer.byteLength(sarifText, "utf8")).toBeLessThanOrEqual(256 * 1024);

    const json = JSON.parse(reportJsonText);
    expect(json.scanId).toBe("bt-fixture-test");
    expect(json.tool).toEqual({ name: "blue-team-pipeline", version: "0.1.0" });
    expect(json.startedAt).toBe("2026-12-15T12:00:00.000Z");
    expect(json.completedAt).toBe("2026-12-15T12:00:00.000Z");
    expect(json.authorization).toMatchObject({
      authorizedBy: "Alice Tester",
      authorizedAt: "2026-12-15T12:00:00.000Z",
    });
    expect(json.authorization.attestation).toContain("explicit authorization");
    expect(json.findings.length).toBeGreaterThanOrEqual(9);
    for (const finding of json.findings) {
      expect(Object.keys(finding).sort()).toEqual(
        [
          "id",
          "ruleId",
          "severity",
          "category",
          "title",
          "asset",
          "location",
          "evidence",
          "impact",
          "remediation",
          "verification",
          "cwe",
        ].sort(),
      );
      expect(finding.ruleId).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/);
      expect(finding.location).not.toMatch(/[?#]/);
    }

    expect(markdown).toContain("# Aegis Blue Team Defensive Assessment Report");
    expect(markdown).toContain("lab.example.test");
    expect(markdown).toContain("Alice Tester");
    expect(markdown).toContain("Priority");
    expect(markdown).toContain("Remediation:");
    expect(markdown).toContain("Verification:");
    expect(markdown).toContain("Coverage and limitations");
    expect(markdown).toContain("not proof");
    expect(markdown).toContain("Import into Aegis");

    const sarif = JSON.parse(sarifText);
    expect(sarif.format).toBe("sarif-2.1.0");
    expect(sarif.source).toEqual({ name: "blue-team-local", reference: "bt-fixture-test" });
    expect(sarif.observedAt).toBe(json.completedAt);
    expect(sarif.log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarif.log.version).toBe("2.1.0");
    expect(sarif.log.runs[0].tool.driver.name).toBe("blue-team-pipeline");
    expect(sarif.log.runs[0].results.length).toBe(json.findings.length);
    for (const item of sarif.log.runs[0].results) {
      expect(item.ruleId).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/);
      expect(typeof item.message.text).toBe("string");
      expect(["none", "note", "warning", "error"]).toContain(item.level);
      const uri = item.locations[0].physicalLocation.artifactLocation.uri;
      expect(uri).toMatch(/^https?:\/\/lab\.example\.test/);
      expect(uri).not.toMatch(/[?#]/);
    }

    const scope = { id: "scope", domain: "lab.example.test" };
    const projectedSarif = await project(sarif, scope, "snapshot-1");
    expect(projectedSarif.format).toBe("sarif-2.1.0");
    expect(projectedSarif.status).toBe("complete");
    expect(projectedSarif.accepted).toBe(sarif.log.runs[0].results.length);
    expect(projectedSarif.excluded).toBe(0);
    expect(projectedSarif.findings.every((finding) => finding.producer === "blue-team-pipeline")).toBe(true);

    const observations = JSON.parse(observationsText);
    expect(observations.format).toBe("aegis-observations-v1");
    expect(observations.source).toEqual({ name: "blue-team-local", reference: "bt-fixture-test" });
    expect(observations.observedAt).toBe(json.completedAt);
    expect(observations.records).toEqual([
      { host: "lab.example.test", kind: "hostname", value: "lab.example.test" },
    ]);
    const projectedObservations = await project(observations, scope, "snapshot-1");
    expect(projectedObservations.status).toBe("complete");
    expect(projectedObservations.accepted).toBe(1);
    expect(projectedObservations.excluded).toBe(0);
    expect(notes).toEqual([]);
  });

  it("marks coverage partial when page or request caps are reached", async () => {
    const { port } = await startFixture();
    const work = await tempDir();
    const base = {
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      ports: [port],
      seedUrls: [`http://lab.example.test:${port}/`],
      resolver: fixtureResolver([]),
      maxDepth: 2,
      delayMs: 0,
      requestTimeoutMs: 1000,
      portTimeoutMs: 300,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
    };
    const pageCapped = await runScan({
      ...base,
      outDir: path.join(work, "pages"),
      maxPages: 1,
      maxRequests: 100,
      scanId: "bt-page-cap",
    });
    expect(pageCapped.report.coverage.status).toBe("partial");
    expect(pageCapped.report.coverage.reasons).toContain("page-cap");
    expect(pageCapped.report.assets.pages).toHaveLength(1);

    const requestCapped = await runScan({
      ...base,
      outDir: path.join(work, "requests"),
      maxPages: 10,
      maxRequests: 2,
      scanId: "bt-request-cap",
    });
    expect(requestCapped.report.coverage.status).toBe("partial");
    expect(requestCapped.report.coverage.reasons).toContain("request-budget");
    expect(requestCapped.report.coverage.requestsUsed).toBeLessThanOrEqual(2);
    expect(requestCapped.report.coverage.requestsLimit).toBe(2);
  });

  it("uses an explicit web-port allowlist and sends zero HTTP bytes to custom/non-web TCP ports", async () => {
    expect([...WEB_PORTS].sort((a, b) => a - b)).toEqual([80, 443, 8080, 8443]);
    for (const port of [80, 443, 8080, 8443]) expect(isWebPort(port), String(port)).toBe(true);
    for (const port of [587, 993, 995, 21, 22, 3306, 12345, 54321]) {
      expect(isWebPort(port), String(port)).toBe(false);
    }

    const received = [];
    const server = net.createServer((socket) => {
      socket.on("data", (chunk) => received.push(chunk));
      socket.on("error", () => {});
    });
    servers.push(server);
    const port = await new Promise((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
    const resolverCalls = [];
    const work = await tempDir();
    const result = await runScan({
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      outDir: path.join(work, "custom-port"),
      ports: [port],
      resolver: fixtureResolver(resolverCalls),
      maxPages: 5,
      delayMs: 0,
      requestTimeoutMs: 500,
      portTimeoutMs: 300,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
      scanId: "bt-custom-port",
    });
    // Give any stray/queued data handler a turn before asserting no bytes.
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(received).toHaveLength(0);
    expect(result.report.assets.openPorts).toEqual([
      { host: "lab.example.test", port, service: "unknown" },
    ]);
    expect(result.report.assets.pages).toEqual([]);
    expect(resolverCalls).toContain("lab.example.test");
    expect(resolverCalls).not.toContain("evil.example.test");

    // Injected open sockets on 587/993/995 are assets only, never HTTP targets.
    let requestCalls = 0;
    const assetOnly = await runScan({
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      outDir: path.join(work, "asset-only"),
      ports: [587, 993, 995],
      resolver: fixtureResolver([]),
      connect: async () => true,
      request: async () => {
        requestCalls++;
        throw new Error("HTTP must not be sent to 587/993/995");
      },
      delayMs: 0,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
      scanId: "bt-asset-only",
    });
    expect(requestCalls).toBe(0);
    expect(assetOnly.report.assets.openPorts.map((entry) => entry.port)).toEqual([
      587, 993, 995,
    ]);
    expect(assetOnly.report.assets.pages).toEqual([]);
    expect(assetOnly.report.findings).toEqual([]);
  });

  it("enforces global DNS/host caps across crawl links and records partial coverage", async () => {
    const hits = [];
    const server = http.createServer((req, res) => {
      hits.push({ url: req.url, host: req.headers.host });
      res.writeHead(200, { "content-type": "text/html" });
      if (req.url === "/") {
        res.end(
          `<a href="/next">next</a><a href="http://extra.lab.example.test:${server.address().port}/x">extra</a>`,
        );
      } else {
        res.end("ok");
      }
    });
    servers.push(server);
    const port = await new Promise((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve(server.address().port));
    });
    const work = await tempDir();
    const resolverCalls = [];
    const resolver = async (host) => {
      resolverCalls.push(host);
      if (host === "lab.example.test" || host === "extra.lab.example.test") {
        return ["127.0.0.1"];
      }
      return [];
    };
    const dnsCapped = await runScan({
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      outDir: path.join(work, "dns-cap"),
      ports: [port],
      seedUrls: [`http://lab.example.test:${port}/`],
      resolver,
      maxRequests: 50,
      maxPages: 10,
      delayMs: 0,
      requestTimeoutMs: 500,
      portTimeoutMs: 300,
      // Enumeration uses 42 queries (wildcard + 41 candidates); leave only 1 for crawl.
      maxDnsQueries: 43,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
      scanId: "bt-dns-cap",
    });
    expect(dnsCapped.report.coverage.status).toBe("partial");
    expect(dnsCapped.report.coverage.reasons).toContain("dns-query-budget");
    expect(dnsCapped.report.coverage.dnsQueries).toBeLessThanOrEqual(43);
    expect(dnsCapped.report.assets.pages).toHaveLength(1);
    expect(hits).toHaveLength(1);

    const hostCapped = await runScan({
      target: "lab.example.test",
      authorizedBy: "Alice Tester",
      confirmAuthorized: true,
      allowPrivate: true,
      outDir: path.join(work, "host-cap"),
      ports: [port],
      seedUrls: [`http://lab.example.test:${port}/`],
      resolver,
      maxHosts: 1,
      maxRequests: 50,
      maxPages: 10,
      delayMs: 0,
      requestTimeoutMs: 500,
      portTimeoutMs: 300,
      now: () => new Date("2026-12-15T12:00:00.000Z"),
      scanId: "bt-host-cap",
    });
    expect(hostCapped.report.coverage.status).toBe("partial");
    expect(hostCapped.report.coverage.reasons).toContain("host-cap");
    expect(resolverCalls).not.toContain("extra.lab.example.test");
    expect(hits.some((hit) => hit.host?.startsWith("extra.lab.example.test"))).toBe(false);
  });
});
