import fs from "node:fs/promises";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { inScope, normalizeHost, safeText, sanitizeUrl } from "./scope.mjs";
import { SEVERITY_ORDER } from "./checks.mjs";

export const TOOL_NAME = "blue-team-pipeline";
export const TOOL_VERSION = "0.1.0";
export const SOURCE_NAME = "blue-team-local";
export const MAX_ENVELOPE_BYTES = 256 * 1024;

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;

function sarifLevel(severity) {
  if (severity === "critical" || severity === "high") return "error";
  if (severity === "medium") return "warning";
  return "note";
}

function findingLocation(finding, root) {
  const safe = sanitizeUrl(finding.location, { root });
  if (safe) return safe;
  const host = normalizeHost(finding.asset);
  if (HOST_RE.test(host) && inScope(host, root)) return `https://${host}/`;
  return `https://${root}/`;
}

export function buildJsonReport(data, findings) {
  const openPorts = [...(data.openPorts || [])]
    .map((entry) => ({
      host: normalizeHost(entry.host),
      port: Number(entry.port),
      service: safeText(entry.service || "unknown", 40),
    }))
    .sort((a, b) => (a.host < b.host ? -1 : a.host > b.host ? 1 : a.port - b.port));
  const pages = [...(data.pages || [])]
    .map((entry) => ({ url: safeText(entry.url, 512), status: Number(entry.status) }))
    .sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
  const hosts = [
    ...new Set(
      (data.hosts || [])
        .map(normalizeHost)
        .filter((host) => HOST_RE.test(host) && inScope(host, data.root)),
    ),
  ].sort();
  return {
    scanId: safeText(data.scanId, 96),
    tool: { name: TOOL_NAME, version: TOOL_VERSION },
    startedAt: data.startedAt,
    completedAt: data.completedAt,
    target: { root: data.root, allowPrivate: data.allowPrivate === true },
    authorization: {
      authorizedBy: safeText(data.authorization?.authorizedBy, 120),
      authorizedAt: data.authorization?.authorizedAt,
      attestation: safeText(data.authorization?.attestation, 300),
    },
    coverage: data.coverage,
    assets: { hosts, openPorts, pages },
    findings: findings.map((finding) => ({
      id: finding.id,
      ruleId: finding.ruleId,
      severity: finding.severity,
      category: finding.category,
      title: finding.title,
      asset: finding.asset,
      location: finding.location,
      evidence: finding.evidence,
      impact: finding.impact,
      remediation: finding.remediation,
      verification: finding.verification,
      cwe: finding.cwe,
    })),
  };
}

export function buildSarifEnvelope({ scanId, observedAt, root, findings }) {
  const results = findings.slice(0, 200).map((finding) => {
    const ruleId = IDENTIFIER_RE.test(finding.ruleId) ? finding.ruleId : "blue-team-finding";
    return {
      ruleId,
      level: sarifLevel(finding.severity),
      message: { text: safeText(finding.title, 200) },
      locations: [
        {
          physicalLocation: {
            artifactLocation: { uri: findingLocation(finding, root) },
          },
        },
      ],
    };
  });
  const log = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: TOOL_VERSION,
          },
        },
        results,
      },
    ],
  };
  const envelope = {
    format: "sarif-2.1.0",
    source: { name: SOURCE_NAME, reference: scanId },
    observedAt,
    log,
  };
  // Measure the exact pretty-printed bytes written to disk (plus trailing newline).
  const serializedSize = () =>
    Buffer.byteLength(JSON.stringify(envelope, null, 2) + "\n", "utf8");
  while (
    envelope.log.runs[0].results.length > 0 &&
    serializedSize() > MAX_ENVELOPE_BYTES
  ) {
    envelope.log.runs[0].results.pop();
  }
  return envelope;
}

export function buildObservationsEnvelope({ scanId, observedAt, root, hosts }) {
  const records = [];
  const seen = new Set();
  for (const value of hosts || []) {
    if (records.length >= 200) break;
    const host = normalizeHost(value);
    if (!host || seen.has(host)) continue;
    if (!HOST_RE.test(host) || !inScope(host, root)) continue;
    seen.add(host);
    records.push({ host, kind: "hostname", value: host });
  }
  return {
    format: "aegis-observations-v1",
    source: { name: SOURCE_NAME, reference: scanId },
    observedAt,
    records,
  };
}

function mdEscape(value, max = 2000) {
  return safeText(value, max)
    .replace(/\\/g, "\\\\")
    .replace(/`/g, "\\`")
    .replace(/\|/g, "\\|")
    .replace(/\*/g, "\\*")
    .replace(/_/g, "\\_")
    .replace(/\[/g, "\\[")
    .replace(/\]/g, "\\]")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function renderMarkdown(report, findings) {
  const lines = [];
  const push = (...items) => lines.push(...items);
  const counts = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]));
  for (const finding of findings) {
    if (finding.severity in counts) counts[finding.severity]++;
    else counts.info++;
  }
  const total = findings.length;
  const coverage = report.coverage || {};

  push("# Aegis Blue Team Defensive Assessment Report", "");
  push("## Scan metadata", "");
  push(`- **Scan ID:** ${mdEscape(report.scanId, 96)}`);
  push(`- **Target root:** ${mdEscape(report.target?.root, 253)}`);
  push(`- **Started (UTC):** ${mdEscape(report.startedAt, 64)}`);
  push(`- **Completed (UTC):** ${mdEscape(report.completedAt, 64)}`);
  push(`- **Authorized by:** ${mdEscape(report.authorization?.authorizedBy, 120)}`);
  push(`- **Authorized at (UTC):** ${mdEscape(report.authorization?.authorizedAt, 64)}`);
  push(`- **Authorization attestation:** ${mdEscape(report.authorization?.attestation, 300)}`);
  push(`- **Tool:** ${mdEscape(report.tool?.name, 96)} ${mdEscape(report.tool?.version, 32)}`);
  push(`- **Private lab range mode:** ${report.target?.allowPrivate ? "enabled (lab-only; link-local, metadata, multicast and reserved IPs remain blocked)" : "disabled"}`);
  push("");

  push("## Severity summary", "");
  push("| Severity | Count |", "| --- | --- |");
  for (const severity of SEVERITY_ORDER) {
    push(`| ${severity} | ${counts[severity]} |`);
  }
  push(`| **Total** | **${total}** |`, "");

  push("## Prioritized findings", "");
  if (!findings.length) {
    push("No findings were produced within the configured checks and bounds. Absence of findings is not proof that the system is free of vulnerabilities or that previous issues are fixed.", "");
  } else {
    push("| Priority | Severity | Rule | Title | Asset | Remediation summary |");
    push("| --- | --- | --- | --- | --- | --- |");
    for (let index = 0; index < findings.length; index++) {
      const finding = findings[index];
      const summary = safeText(finding.remediation, 400).split(/(?<=\.)\s/)[0] || finding.remediation;
      push(
        `| ${index + 1} | ${mdEscape(finding.severity, 16)} | ${mdEscape(finding.ruleId, 96)} | ${mdEscape(finding.title, 200)} | ${mdEscape(finding.asset, 253)} | ${mdEscape(summary, 180)} |`,
      );
    }
    push("");
  }

  push("## Finding details", "");
  if (!findings.length) push("No detailed findings.", "");
  for (let index = 0; index < findings.length; index++) {
    const finding = findings[index];
    push(`### Priority ${index + 1}: ${mdEscape(finding.id, 32)} — ${mdEscape(finding.title, 200)}`, "");
    push(`- **Rule ID:** ${mdEscape(finding.ruleId, 96)}`);
    push(`- **Severity:** ${mdEscape(finding.severity, 16)}`);
    push(`- **Category:** ${mdEscape(finding.category, 64)}`);
    push(`- **Asset:** ${mdEscape(finding.asset, 253)}`);
    push(`- **Location:** ${mdEscape(finding.location, 512)}`);
    push(`- **CWE:** ${mdEscape(finding.cwe, 32)}`);
    push(`- **Evidence:** ${mdEscape(finding.evidence, 400)}`);
    push(`- **Impact:** ${mdEscape(finding.impact, 400)}`);
    push(`- **Remediation:** ${mdEscape(finding.remediation, 800)}`);
    push(`- **Verification:** ${mdEscape(finding.verification, 400)}`, "");
  }

  push("## Discovered assets", "");
  push("### Hosts", "");
  if (report.assets.hosts.length) {
    for (const host of report.assets.hosts) push(`- ${mdEscape(host, 253)}`);
  } else {
    push("- (none resolved within scope)");
  }
  push("", "### Open ports", "");
  if (report.assets.openPorts.length) {
    push("| Host | Port | Service |", "| --- | --- | --- |");
    for (const entry of report.assets.openPorts) {
      push(`| ${mdEscape(entry.host, 253)} | ${entry.port} | ${mdEscape(entry.service, 40)} |`);
    }
  } else {
    push("(none discovered in the configured port list)");
  }
  push("", "### Crawled pages", "");
  if (report.assets.pages.length) {
    push("| URL | HTTP status |", "| --- | --- |");
    for (const page of report.assets.pages) {
      push(`| ${mdEscape(page.url, 512)} | ${page.status} |`);
    }
  } else {
    push("(no in-scope HTTP(S) pages responded)");
  }
  push("");

  push("## Coverage and limitations", "");
  push(`- **Coverage status:** ${mdEscape(coverage.status || "unknown", 32)}`);
  push(`- **Partial reasons:** ${coverage.reasons && coverage.reasons.length ? coverage.reasons.map((reason) => mdEscape(reason, 64)).join(", ") : "none"}`);
  push(`- **Wildcard DNS detected:** ${coverage.wildcardDns ? "yes (host enumeration coverage is unreliable)" : "no"}`);
  push(`- **Requests used / limit:** ${coverage.requestsUsed ?? 0} / ${coverage.requestsLimit ?? 0}`);
  push(`- **DNS queries:** ${coverage.dnsQueries ?? 0} / ${coverage.limits?.maxDnsQueries ?? 0}`);
  push(`- **Hosts discovered:** ${report.assets.hosts.length}${coverage.hostsTracked !== undefined ? `; tracked during crawl: ${coverage.hostsTracked}` : ""}`);
  push(`- **Open ports found:** ${report.assets.openPorts.length}`);
  push(`- **Pages fetched:** ${report.assets.pages.length}`);
  push(`- **Findings included / before cap:** ${findings.length} / ${coverage.findingsTotal ?? findings.length}`);
  push(`- **SARIF results included / dropped:** ${coverage.sarifResultsIncluded ?? findings.length} / ${coverage.sarifResultsDropped ?? 0}`);
  push(`- **Excluded links:** ${coverage.excludedLinks ?? 0}; **excluded redirects:** ${coverage.excludedRedirects ?? 0}; **request errors:** ${coverage.requestErrors ?? 0}`);
  if (coverage.limits) {
    const limits = coverage.limits;
    push(`- **Bounds:** max hosts ${limits.maxHosts}, max addresses/host ${limits.maxAddressesPerHost ?? 4}, max DNS queries ${limits.maxDnsQueries}, max pages ${limits.maxPages}, max depth ${limits.maxDepth}, max requests ${limits.maxRequests}, max redirects ${limits.maxRedirects}, max response bytes ${limits.maxBytes}, port timeout ${limits.portTimeoutMs} ms, request timeout ${limits.requestTimeoutMs} ms, port concurrency ${limits.portConcurrency}.`);
  }
  push("", "Limitations:", "");
  push("- Host enumeration uses a small built-in common-label wordlist (root, www and about 40 labels); it does not query certificate transparency or brute force, so absence of a host is not evidence that it does not exist.");
  push("- Port discovery performs TCP connects only against the configured common port list; filtered ports and other services may be missed.");
  push("- Checks are unauthenticated and non-destructive: GET/HEAD HTTP(S) requests, TLS handshakes, DNS lookups and exposed-file signature checks only. There is no exploitation, brute force or authenticated coverage.");
  push("- Absence of a finding is not proof that a vulnerability is fixed or that none exists; verify remediation directly and re-scan after changes.");
  push("- Wildcard DNS, DNS/host/address caps, page/port/request caps, response truncation, redirect limits and request errors mark coverage partial and limit completeness; off-scope links and redirects are excluded from fetching and counted separately.");
  push("- Response bodies, query values, credentials, request headers/set-cookie values and cookie names are never written to these outputs. Optional private lab mode still enforces authorization, scope, redirect and IP safety rules.");
  push("");

  push("## Import into Aegis", "");
  push("1. Import `blue-team-observations.json` into the matching Aegis scope. It is already an `aegis-observations-v1` envelope with source `blue-team-local`; hostname records are treated as unverified claims.");
  push("2. Import `blue-team-findings.sarif` into the same scope. It is already a `sarif-2.1.0` Aegis envelope whose `log` contains SARIF 2.1.0 results from producer `blue-team-pipeline`; messages are discarded and only in-scope HTTP(S) locations are projected.");
  push("3. Pair the inventory and SARIF snapshots in Blue Team review and record remediation separately. Never treat lack of evidence in a later scan as proof of a fix.");
  push("");
  return lines.join("\n");
}

export function buildArtifacts(data) {
  const findings = data.findings || [];
  const json = buildJsonReport(data, findings);
  const sarif = buildSarifEnvelope({
    scanId: json.scanId,
    observedAt: json.completedAt,
    root: json.target.root,
    findings,
  });
  const observations = buildObservationsEnvelope({
    scanId: json.scanId,
    observedAt: json.completedAt,
    root: json.target.root,
    hosts: json.assets.hosts,
  });
  const sarifResultsIncluded = sarif.log.runs[0].results.length;
  const sarifResultsDropped = findings.length - sarifResultsIncluded;
  if (sarifResultsDropped > 0) {
    const existingReasons = Array.isArray(json.coverage?.reasons)
      ? json.coverage.reasons
      : [];
    json.coverage = {
      ...json.coverage,
      status: "partial",
      reasons: [...new Set([...existingReasons, "sarif-results-dropped"])].sort(),
      sarifResultsIncluded,
      sarifResultsDropped,
    };
  }
  const markdown = renderMarkdown(json, findings);
  return { markdown, json, sarif, observations };
}

export async function assertOutputDirAvailable(outDir) {
  if (!outDir || typeof outDir !== "string") throw new Error("Output directory is required");
  let stats;
  try {
    stats = await fs.stat(outDir);
  } catch (error) {
    if (error?.code === "ENOENT") return;
    throw error;
  }
  if (!stats.isDirectory()) throw new Error(`Output path exists and is not a directory: ${outDir}`);
  const entries = await fs.readdir(outDir);
  if (entries.length > 0) throw new Error(`Output directory is not empty: ${outDir}`);
}

export async function writeArtifacts(outDir, artifacts) {
  const files = {
    markdown: path.join(outDir, "blue-team-report.md"),
    json: path.join(outDir, "blue-team-report.json"),
    sarif: path.join(outDir, "blue-team-findings.sarif"),
    observations: path.join(outDir, "blue-team-observations.json"),
  };
  const contents = {
    markdown: artifacts.markdown,
    json: JSON.stringify(artifacts.json, null, 2) + "\n",
    sarif: JSON.stringify(artifacts.sarif, null, 2) + "\n",
    observations: JSON.stringify(artifacts.observations, null, 2) + "\n",
  };
  let createdDir = false;
  try {
    try {
      await fs.stat(outDir);
    } catch (error) {
      if (error?.code === "ENOENT") {
        await fs.mkdir(outDir, { recursive: true });
        createdDir = true;
      } else {
        throw error;
      }
    }
    const existing = await fs.readdir(outDir);
    if (existing.length > 0) throw new Error(`Output directory is not empty: ${outDir}`);
    const suffix = `${process.pid}-${randomBytes(4).toString("hex")}`;
    const tempFiles = [];
    const finalFiles = [];
    try {
      for (const key of Object.keys(files)) {
        const temp = path.join(outDir, `.blue-team-${key}.tmp-${suffix}`);
        await fs.writeFile(temp, contents[key], { encoding: "utf8", flag: "wx" });
        tempFiles.push({ temp, final: files[key] });
      }
      for (const entry of tempFiles) {
        await fs.rename(entry.temp, entry.final);
        finalFiles.push(entry.final);
      }
    } catch (error) {
      for (const entry of tempFiles) {
        try {
          await fs.unlink(entry.temp);
        } catch {
          /* ignore cleanup errors */
        }
      }
      for (const file of finalFiles) {
        try {
          await fs.unlink(file);
        } catch {
          /* ignore cleanup errors */
        }
      }
      throw error;
    }
  } catch (error) {
    if (createdDir) {
      try {
        const remaining = await fs.readdir(outDir);
        if (remaining.length === 0) await fs.rmdir(outDir);
      } catch {
        /* ignore cleanup errors */
      }
    }
    throw error;
  }
  return files;
}
