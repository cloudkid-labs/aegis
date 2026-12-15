import { afterEach, describe, expect, it } from "vitest";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { project } from "../../src/inventory/input.ts";
import {
  buildArtifacts,
  buildSarifEnvelope,
  writeArtifacts,
} from "./report.mjs";
import {
  finalizeFindings,
  httpFindings,
  portFindings,
  sensitivePathFinding,
  tlsFindings,
} from "./checks.mjs";

const tempDirs = [];
afterEach(async () => {
  while (tempDirs.length) {
    const dir = tempDirs.pop();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

async function tempDir() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "aegis-blue-report-"));
  tempDirs.push(dir);
  return dir;
}

function sampleData() {
  const root = "lab.example.test";
  const findings = finalizeFindings([
    ...httpFindings({
      url: "http://lab.example.test:8080/?token=SYNTHETIC_QUERY_MARKER",
      headers: { server: "TestServer/1.2.3" },
    }),
    ...tlsFindings({
      host: root,
      tls: {
        connected: true,
        authorized: false,
        authorizationError: "SELF_SIGNED_CERT_IN_CHAIN",
        hostnameMismatch: true,
        identityError: "Hostname mismatch",
        validTo: "2026-12-20T00:00:00.000Z",
        daysRemaining: 5,
      },
    }),
    ...portFindings({ host: root, port: 3306 }),
    sensitivePathFinding("/.env", { origin: "http://lab.example.test:8080", status: 200 }),
  ]).findings;
  return {
    scanId: "bt-20261215T120000Z-test1234",
    startedAt: "2026-12-15T12:00:00.000Z",
    completedAt: "2026-12-15T12:00:05.000Z",
    root,
    allowPrivate: true,
    authorization: {
      authorizedBy: "Alice | Tester `ops` <admin>",
      authorizedAt: "2026-12-15T12:00:00.000Z",
      attestation: "Operator confirmed explicit authorization to assess the target scope.",
    },
    coverage: {
      status: "partial",
      reasons: ["request-budget", "wildcard-dns"],
      wildcardDns: true,
      dnsQueries: 3,
      hostsDiscovered: 2,
      openPortsFound: 3,
      pagesFetched: 1,
      requestsUsed: 150,
      requestsLimit: 150,
      excludedLinks: 2,
      excludedRedirects: 1,
      requestErrors: 0,
      findingsTotal: findings.length,
      findingsIncluded: findings.length,
      findingsTruncated: false,
      limits: {
        maxHosts: 20,
        maxDnsQueries: 64,
        maxPages: 25,
        maxDepth: 2,
        maxRequests: 150,
        maxRedirects: 4,
        maxBytes: 262144,
        portTimeoutMs: 800,
        requestTimeoutMs: 5000,
        portConcurrency: 8,
        delayMs: 100,
      },
    },
    hosts: ["www.lab.example.test", "lab.example.test", "out.example.test"],
    openPorts: [
      { host: root, port: 8080, service: "http-alt" },
      { host: root, port: 3306, service: "mysql" },
    ],
    pages: [
      { url: "http://lab.example.test:8080/", status: 200 },
      { url: "http://lab.example.test:8080/logo.png", status: 200 },
    ],
    findings,
  };
}

describe("blue team reports and Aegis envelopes", () => {
  it("builds JSON, Markdown, SARIF envelope and observations envelope with required content", async () => {
    const data = sampleData();
    const artifacts = buildArtifacts(data);

    expect(artifacts.json).toMatchObject({
      scanId: data.scanId,
      tool: { name: "blue-team-pipeline", version: "0.1.0" },
      startedAt: data.startedAt,
      completedAt: data.completedAt,
      target: { root: "lab.example.test", allowPrivate: true },
      authorization: {
        authorizedBy: "Alice | Tester `ops` <admin>",
        authorizedAt: data.authorization.authorizedAt,
        attestation: data.authorization.attestation,
      },
      assets: {
        hosts: ["lab.example.test", "www.lab.example.test"],
      },
    });
    expect(artifacts.json.assets.hosts).toEqual(["lab.example.test", "www.lab.example.test"]);
    expect(artifacts.json.assets.openPorts).toEqual([
      { host: "lab.example.test", port: 3306, service: "mysql" },
      { host: "lab.example.test", port: 8080, service: "http-alt" },
    ]);
    const requiredFindingKeys = [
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
    ];
    for (const finding of artifacts.json.findings) {
      expect(Object.keys(finding).sort()).toEqual([...requiredFindingKeys].sort());
      expect(finding.location).not.toMatch(/[?#]/);
      expect(finding.location).not.toContain("SYNTHETIC_QUERY_MARKER");
    }

    const md = artifacts.markdown;
    expect(md).toContain("# Aegis Blue Team Defensive Assessment Report");
    expect(md).toContain("Target root:** lab.example.test");
    expect(md).toContain("Authorized by:** Alice \\| Tester \\`ops\\` &lt;admin&gt;");
    expect(md).toContain("Prioritized findings");
    expect(md).toContain("Priority");
    expect(md).toContain("Remediation:**");
    expect(md).toContain("Verification:**");
    expect(md).toContain("Coverage and limitations");
    expect(md).toContain("not proof");
    expect(md).toContain("excluded from fetching and counted separately");
    expect(md).toContain("Import into Aegis");
    expect(md).toContain("wildcard-dns");
    expect(md).not.toContain("SYNTHETIC_SECRET");
    expect(md).not.toContain("SYNTHETIC_QUERY_MARKER");

    const sarifEnvelope = artifacts.sarif;
    expect(sarifEnvelope.format).toBe("sarif-2.1.0");
    expect(sarifEnvelope.source).toEqual({
      name: "blue-team-local",
      reference: data.scanId,
    });
    expect(sarifEnvelope.observedAt).toBe(data.completedAt);
    expect(sarifEnvelope.log.$schema).toBe("https://json.schemastore.org/sarif-2.1.0.json");
    expect(sarifEnvelope.log.version).toBe("2.1.0");
    expect(sarifEnvelope.log.runs).toHaveLength(1);
    expect(sarifEnvelope.log.runs[0].tool.driver.name).toBe("blue-team-pipeline");
    const results = sarifEnvelope.log.runs[0].results;
    expect(results.length).toBe(artifacts.json.findings.length);
    const allowedLevels = new Set(["none", "note", "warning", "error"]);
    for (const result of results) {
      expect(result.ruleId).toMatch(/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/);
      expect(result.message.text).toBeTypeOf("string");
      expect(allowedLevels.has(result.level)).toBe(true);
      expect(result.locations[0].physicalLocation.artifactLocation.uri).toMatch(
        /^(https?:\/\/lab\.example\.test)/,
      );
    }
    expect(results.find((result) => result.ruleId === "exposed-env-file").level).toBe("error");
    expect(results.find((result) => result.ruleId === "missing-content-security-policy").level).toBe("warning");
    expect(results.find((result) => result.ruleId === "version-disclosure").level).toBe("note");
    expect(Buffer.byteLength(JSON.stringify(sarifEnvelope))).toBeLessThanOrEqual(256 * 1024);
    expect(Buffer.byteLength(JSON.stringify(artifacts.observations))).toBeLessThanOrEqual(256 * 1024);

    const observations = artifacts.observations;
    expect(observations.format).toBe("aegis-observations-v1");
    expect(observations.source).toEqual({ name: "blue-team-local", reference: data.scanId });
    expect(observations.observedAt).toBe(data.completedAt);
    expect(observations.records).toEqual([
      { host: "lab.example.test", kind: "hostname", value: "lab.example.test" },
      { host: "www.lab.example.test", kind: "hostname", value: "www.lab.example.test" },
    ]);

    const scope = { id: "scope", domain: "lab.example.test" };
    const projectedObs = await project(observations, scope, "snapshot-1");
    expect(projectedObs.status).toBe("complete");
    expect(projectedObs.accepted).toBe(2);
    expect(projectedObs.excluded).toBe(0);
    expect(projectedObs.observations).toHaveLength(2);

    const projectedSarif = await project(sarifEnvelope, scope, "snapshot-1");
    expect(projectedSarif.status).toBe("complete");
    expect(projectedSarif.accepted).toBe(results.length);
    expect(projectedSarif.excluded).toBe(0);
    expect(projectedSarif.findings.every((item) => item.producer === "blue-team-pipeline")).toBe(true);
    expect(projectedSarif.findings.every((item) => typeof item.uncertain === "boolean")).toBe(true);
    expect(projectedSarif.findings.find((item) => item.sourceRuleId === "exposed-env-file")?.uncertain).toBe(true);
    expect(projectedSarif.findings.some((item) => item.uncertain === false)).toBe(true);
  });

  it("keeps SARIF results and locations in-scope and within the 200-result cap", () => {
    const baseFindings = finalizeFindings(
      Array.from({ length: 205 }, (_, index) => ({
        ruleId: `rule-${index}`,
        severity: index % 3 === 0 ? "critical" : index % 3 === 1 ? "medium" : "info",
        category: "test",
        title: `Finding ${index}`,
        asset: "lab.example.test",
        location: `http://lab.example.test/${index}?secret=1#x`,
        evidence: "evidence",
        impact: "impact",
        remediation: "remediation",
        verification: "verification",
        cwe: "CWE-200",
      })),
    );
    expect(baseFindings.findings).toHaveLength(200);
    const envelope = buildSarifEnvelope({
      scanId: "bt-test",
      observedAt: "2026-12-15T12:00:05.000Z",
      root: "lab.example.test",
      findings: [
        ...baseFindings.findings.slice(0, 1),
        {
          ...baseFindings.findings[0],
          ruleId: "host-finding",
          location: "https://evil.example.test/",
          asset: "evil.example.test",
        },
      ],
    });
    const results = envelope.log.runs[0].results;
    expect(results.length).toBeLessThanOrEqual(200);
    for (const result of results) {
      const uri = result.locations[0].physicalLocation.artifactLocation.uri;
      expect(uri).not.toMatch(/[?#]/);
      expect(uri).not.toContain("evil.example.test");
      expect(uri.startsWith("http://lab.example.test/") || uri === "https://lab.example.test/").toBe(true);
    }
  });

  it("writes files atomically-enough and refuses a non-empty output directory", async () => {
    const artifacts = buildArtifacts(sampleData());
    const dir = await tempDir();
    const files = await writeArtifacts(dir, artifacts);
    expect(Object.keys(files).sort()).toEqual(["json", "markdown", "observations", "sarif"]);
    const names = (await fs.readdir(dir)).sort();
    expect(names).toEqual([
      "blue-team-findings.sarif",
      "blue-team-observations.json",
      "blue-team-report.json",
      "blue-team-report.md",
    ]);
    const written = JSON.parse(await fs.readFile(files.json, "utf8"));
    expect(written.scanId).toBe("bt-20261215T120000Z-test1234");
    const writtenSarif = JSON.parse(await fs.readFile(files.sarif, "utf8"));
    const scope = { id: "scope", domain: "lab.example.test" };
    const projected = await project(writtenSarif, scope, "snapshot-1");
    expect(projected.status).toBe("complete");
    expect(projected.excluded).toBe(0);
    expect(Buffer.byteLength(await fs.readFile(files.sarif, "utf8"))).toBeLessThanOrEqual(256 * 1024);

    await expect(writeArtifacts(dir, artifacts)).rejects.toThrow(/not empty/);
  });

  it("trims SARIF results against exact written bytes, marks coverage partial and stays importable", async () => {
    const data = sampleData();
    const longPath = "segment-".repeat(160);
    data.findings = finalizeFindings(
      Array.from({ length: 200 }, (_, index) => ({
        ruleId: `rule-${String(index).padStart(3, "0")}`,
        severity: "medium",
        category: "test",
        title: `Finding ${index} ${"T".repeat(170)}`,
        asset: "lab.example.test",
        location: `http://lab.example.test/${longPath}/${index}`,
        evidence: "evidence",
        impact: "impact",
        remediation: "remediation",
        verification: "verification",
        cwe: "CWE-200",
      })),
    ).findings;
    data.coverage.findingsTotal = data.findings.length;
    data.coverage.findingsIncluded = data.findings.length;
    const artifacts = buildArtifacts(data);
    const results = artifacts.sarif.log.runs[0].results;
    expect(results.length).toBeLessThan(200);
    expect(artifacts.sarif.log.runs[0].results.length).toBe(results.length);
    expect(artifacts.json.coverage.status).toBe("partial");
    expect(artifacts.json.coverage.reasons).toContain("sarif-results-dropped");
    expect(artifacts.json.coverage.sarifResultsIncluded).toBe(results.length);
    expect(artifacts.json.coverage.sarifResultsDropped).toBe(200 - results.length);
    expect(artifacts.markdown).toContain("sarif-results-dropped");
    expect(artifacts.markdown).toContain("SARIF results included / dropped");

    const dir = await tempDir();
    const files = await writeArtifacts(dir, artifacts);
    const text = await fs.readFile(files.sarif, "utf8");
    expect(Buffer.byteLength(text, "utf8")).toBeLessThanOrEqual(256 * 1024);
    const parsed = JSON.parse(text);
    expect(parsed.log.runs[0].results.length).toBe(results.length);
    const projected = await project(
      parsed,
      { id: "scope", domain: "lab.example.test" },
      "snapshot-1",
    );
    expect(projected.status).toBe("complete");
    expect(projected.accepted).toBe(results.length);
    expect(projected.excluded).toBe(0);
  });
});
