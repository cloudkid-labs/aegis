#!/usr/bin/env node
// Local-only, owner-approved defensive assessment CLI. Never imported by the Worker or CI.
import { runScan } from "./blue-team/run.mjs";
import { SEVERITY_ORDER } from "./blue-team/checks.mjs";

const USAGE = `Aegis Blue Team local active assessment (opt-in, local-only)

Usage:
  node scripts/blue-team-scan.mjs --target <domain> --authorized-by <name> --confirm-authorized [options]
  yarn blue-team --target <domain> --authorized-by <name> --confirm-authorized [options]

Required:
  --target <domain>        Exact in-scope root domain (not URL, IP, wildcard, single label or public suffix)
  --authorized-by <name>   Named operator attesting authorization
  --confirm-authorized     Explicit authorization attestation; required before any resolver/network call

Options:
  --out <dir>              Output directory (default: blue-team-report; must be absent or empty)
  --ports <list>           Comma-separated ports/ranges (default common list; max 64 ports)
  --allow-private          Lab-only: allow RFC1918/loopback/ULA addresses; metadata, link-local,
                           multicast, reserved and public-suffix/scope/TLS rules stay enforced
  --help, -h               Show this help without touching the network or filesystem

Outputs:
  blue-team-report.md, blue-team-report.json, blue-team-findings.sarif, blue-team-observations.json
  SARIF and observations files are direct Aegis import envelopes (sarif-2.1.0 / aegis-observations-v1).

Safety:
  Local CLI only (no Worker/API/CI integration). Non-destructive DNS, TCP connect, GET/HEAD HTTP(S)
  and TLS handshake checks with bounded hosts, ports, pages, depth, redirects, requests, response
  bytes and findings. Authorization is validated before any resolver or network activity.`;

function parseArgs(argv) {
  const options = {
    target: undefined,
    authorizedBy: undefined,
    confirmAuthorized: false,
    allowPrivate: false,
    out: undefined,
    ports: undefined,
    help: false,
  };
  const takesValue = new Set(["--target", "--authorized-by", "--out", "--ports"]);
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === "--help" || arg === "-h") {
      options.help = true;
      continue;
    }
    if (arg === "--confirm-authorized") {
      options.confirmAuthorized = true;
      continue;
    }
    if (arg === "--allow-private") {
      options.allowPrivate = true;
      continue;
    }
    let name = arg;
    let inlineValue;
    if (arg.startsWith("--") && arg.includes("=")) {
      const split = arg.indexOf("=");
      name = arg.slice(0, split);
      inlineValue = arg.slice(split + 1);
    }
    if (!takesValue.has(name)) throw new Error(`Unknown option: ${arg}`);
    let value = inlineValue;
    if (value === undefined) {
      value = argv[++index];
      if (value === undefined || value.startsWith("--")) {
        throw new Error(`Missing value for ${name}`);
      }
    }
    if (value.trim() === "") throw new Error(`Empty value for ${name}`);
    if (name === "--target") options.target = value;
    else if (name === "--authorized-by") options.authorizedBy = value;
    else if (name === "--out") options.out = value;
    else if (name === "--ports") options.ports = value;
  }
  return options;
}

async function main() {
  const rawArgs = process.argv.slice(2);
  if (rawArgs.includes("--help") || rawArgs.includes("-h")) {
    console.log(USAGE);
    return;
  }
  let parsed;
  try {
    parsed = parseArgs(process.argv.slice(2));
  } catch (error) {
    console.error(`Error: ${error.message}\n`);
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  if (parsed.help) {
    console.log(USAGE);
    return;
  }
  if (!parsed.target) {
    console.error("Error: --target <domain> is required\n");
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  if (!parsed.authorizedBy) {
    console.error("Error: --authorized-by <name> is required\n");
    console.error(USAGE);
    process.exitCode = 2;
    return;
  }
  if (!parsed.confirmAuthorized) {
    console.error("Error: explicit authorization attestation required: pass --confirm-authorized\n");
    process.exitCode = 2;
    return;
  }
  try {
    const result = await runScan({
      target: parsed.target,
      authorizedBy: parsed.authorizedBy,
      confirmAuthorized: parsed.confirmAuthorized,
      allowPrivate: parsed.allowPrivate,
      outDir: parsed.out ?? "blue-team-report",
      ports: parsed.ports,
    });
    const report = result.report;
    const counts = Object.fromEntries(SEVERITY_ORDER.map((severity) => [severity, 0]));
    for (const finding of report.findings) counts[finding.severity] = (counts[finding.severity] ?? 0) + 1;
    console.log(`Blue Team local assessment complete: ${report.scanId}`);
    console.log(`Target: ${report.target.root} (coverage: ${report.coverage.status})`);
    console.log(
      `Hosts: ${report.assets.hosts.length}; open ports: ${report.assets.openPorts.length}; pages: ${report.assets.pages.length}`,
    );
    console.log(
      `Findings: ${report.findings.length} (critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}, info ${counts.info})`,
    );
    if (report.coverage.reasons.length) {
      console.log(`Partial reasons: ${report.coverage.reasons.join(", ")}`);
    }
    console.log("Outputs:");
    for (const file of Object.values(result.files || {})) console.log(`  ${file}`);
  } catch (error) {
    console.error(`Error: ${error?.message || String(error)}`);
    process.exitCode = 1;
  }
}

await main();
