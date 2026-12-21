import { randomBytes } from "node:crypto";
import {
  MAX_ADDRESSES_PER_HOST,
  hasForbiddenUnicode,
  normalizeHost,
  normalizeTarget,
  safeText,
} from "./scope.mjs";
import {
  DEFAULT_PORTS,
  MAX_BYTES,
  MAX_CRAWL_PAGES,
  MAX_DNS_QUERIES,
  MAX_HOSTS,
  MAX_PORT_CONCURRENCY,
  MAX_REDIRECTS,
  MAX_REQUESTS,
  createBudget,
  crawlSite,
  defaultResolver,
  enumerateHosts,
  fetchWithRedirects,
  inspectTls as defaultInspectTls,
  parsePorts,
  scanPorts,
} from "./network.mjs";
import {
  MAX_FINDINGS,
  SENSITIVE_PATHS,
  createHttpFindingCollector,
  detectSensitivePath,
  finalizeFindings,
  httpUpgradeFindings,
  portFindings,
  sensitivePathFinding,
  serviceForPort,
  tlsFindings,
} from "./checks.mjs";
import { assertOutputDirAvailable, buildArtifacts, writeArtifacts } from "./report.mjs";

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const TLS_WEB_PORTS = new Set([443, 8443]);
// Explicit allowlist for default HTTP(S) seeds, crawl origins and allowed ports.
export const WEB_PORTS = Object.freeze([80, 443, 8080, 8443]);
const WEB_PORT_SET = new Set(WEB_PORTS);
const ATTESTATION_TEXT =
  "Operator confirmed explicit authorization to assess the target scope.";

export function isWebPort(port) {
  return WEB_PORT_SET.has(Number(port));
}

function validateAuthorization({ authorizedBy, confirmAuthorized }) {
  if (typeof authorizedBy !== "string" || authorizedBy.trim().length === 0) {
    throw new Error("Authorization requires a non-empty --authorized-by name");
  }
  if (
    authorizedBy.length > 120 ||
    hasForbiddenUnicode(authorizedBy) ||
    /[\u0000-\u001f\u007f-\u009f]/.test(authorizedBy)
  ) {
    throw new Error("Invalid --authorized-by value: use a short printable name");
  }
  const name = authorizedBy.trim();
  const persisted = safeText(name, 120);
  if (!name || !persisted) {
    throw new Error("Authorization requires a non-empty --authorized-by name");
  }
  if (confirmAuthorized !== true) {
    throw new Error(
      "Explicit authorization attestation required: pass --confirm-authorized",
    );
  }
  return persisted;
}

function boundedInt(value, fallback, min, max) {
  if (value === undefined || value === null) return fallback;
  const number = Number(value);
  if (!Number.isFinite(number)) return fallback;
  return Math.max(min, Math.min(max, Math.floor(number)));
}

function validateScanId(value) {
  if (typeof value !== "string" || !IDENTIFIER_RE.test(value)) {
    throw new Error("scanId must match Aegis identifier rules");
  }
  return value;
}

function compactUtc(iso) {
  return iso.replace(/[-:]/g, "").replace(/\.\d{3}Z$/, "Z");
}

function defaultSeedForPort(host, port) {
  if (!isWebPort(port)) return null;
  if (TLS_WEB_PORTS.has(port)) {
    return `https://${host}${port === 443 ? "" : `:${port}`}/`;
  }
  return `http://${host}${port === 80 ? "" : `:${port}`}/`;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function runScan(options = {}) {
  // Authorization is checked before any resolver, socket or filesystem write.
  const authorizedBy = validateAuthorization(options);
  const root = normalizeTarget(options.target);
  const allowPrivate = options.allowPrivate === true;
  const resolver = options.resolver ?? defaultResolver;
  if (typeof resolver !== "function") throw new Error("resolver must be a function");
  const request = options.request;
  const connect = options.connect;
  const inspectTlsFn = options.inspectTls ?? defaultInspectTls;
  if (typeof inspectTlsFn !== "function") throw new Error("inspectTls must be a function");

  const ports = parsePorts(options.ports);
  const maxHosts = boundedInt(options.maxHosts, MAX_HOSTS, 1, MAX_HOSTS);
  const maxDnsQueries = boundedInt(options.maxDnsQueries, MAX_DNS_QUERIES, 1, MAX_DNS_QUERIES);
  const maxPages = boundedInt(options.maxPages, MAX_CRAWL_PAGES, 1, MAX_CRAWL_PAGES);
  const maxDepth = boundedInt(options.maxDepth, 2, 0, 2);
  const maxRequests = boundedInt(options.maxRequests, MAX_REQUESTS, 1, MAX_REQUESTS);
  const maxRedirects = boundedInt(options.maxRedirects, MAX_REDIRECTS, 0, 5);
  const maxBytes = boundedInt(options.maxBytes, MAX_BYTES, 1024, MAX_BYTES);
  const portTimeoutMs = boundedInt(options.portTimeoutMs, 800, 50, 5000);
  const requestTimeoutMs = boundedInt(options.requestTimeoutMs, 5000, 50, 30000);
  const portConcurrency = boundedInt(options.portConcurrency, MAX_PORT_CONCURRENCY, 1, MAX_PORT_CONCURRENCY);
  const delayMs = boundedInt(options.delayMs, 100, 0, 2000);
  const write = options.write !== false;
  const outDir = options.outDir ?? "blue-team-report";

  const nowFn = typeof options.now === "function" ? options.now : () => new Date();
  const startedAt = nowFn().toISOString();
  const scanId =
    options.scanId !== undefined
      ? validateScanId(options.scanId)
      : `bt-${compactUtc(startedAt)}-${randomBytes(4).toString("hex")}`;

  if (write) await assertOutputDirAvailable(outDir);

  const budget = createBudget(maxRequests);
  const reasons = [];
  const addReason = (reason) => {
    if (reason && !reasons.includes(reason)) reasons.push(reason);
  };
  const allFindings = [];

  // 1. Bounded DNS enumeration.
  const enumeration = await enumerateHosts({
    root,
    resolver,
    allowPrivate,
    maxHosts,
    maxQueries: maxDnsQueries,
    wildcardLabel: options.wildcardLabel,
  });
  for (const reason of enumeration.coverage.reasons) addReason(reason);
  const hosts = enumeration.hosts;
  if (!hosts.length) addReason("no-hosts-resolved");
  const dnsBudget = {
    limit: maxDnsQueries,
    used: enumeration.queries,
    take() {
      if (this.used >= this.limit) return false;
      this.used++;
      return true;
    },
  };
  const trackedHosts = new Set(hosts.map((entry) => entry.host));
  const hostBudget = {
    limit: maxHosts,
    hosts: trackedHosts,
    allow(host) {
      const name = normalizeHost(host);
      if (!name) return false;
      if (trackedHosts.has(name)) return true;
      if (trackedHosts.size >= maxHosts) return false;
      trackedHosts.add(name);
      return true;
    },
  };

  // 2. TCP port discovery on validated resolved addresses.
  const portScan = await scanPorts({
    hosts,
    ports,
    allowPrivate,
    timeoutMs: portTimeoutMs,
    concurrency: portConcurrency,
    connect,
  });
  if (portScan.skipped > 0) addReason("blocked-address");
  const openPorts = portScan.open;
  for (const entry of openPorts) {
    allFindings.push(...portFindings({ host: entry.host, port: entry.port }));
  }

  // 3. TLS handshake inspection on open web TLS ports (synthetic injectable for tests).
  const nowMs = nowFn().getTime();
  for (const entry of openPorts) {
    if (!TLS_WEB_PORTS.has(entry.port)) continue;
    const hostEntry = hosts.find((item) => item.host === entry.host);
    const addresses = hostEntry ? hostEntry.addresses : [entry.address];
    let result = null;
    for (const address of addresses) {
      result = await inspectTlsFn({
        host: entry.host,
        address,
        port: entry.port,
        timeoutMs: requestTimeoutMs,
        allowPrivate,
        now: nowMs,
      });
      if (result && result.connected) break;
    }
    if (result && result.connected) {
      allFindings.push(
        ...tlsFindings({
          host: entry.host,
          port: entry.port,
          tls: result,
          now: nowMs,
        }),
      );
    } else if (result && !result.blocked) {
      addReason("tls-handshake-failed");
    }
  }

  // 4. Same-scope bounded crawl plus per-origin HTTP checks.
  // Default seeds and crawl ports are limited to the explicit WEB_PORTS allowlist;
  // non-web ports (custom, 587, 993, 995, etc.) receive no HTTP bytes.
  const explicitSeeds = Array.isArray(options.seedUrls);
  let seeds;
  if (explicitSeeds) {
    seeds = options.seedUrls.map(String);
  } else {
    seeds = [];
    for (const entry of openPorts) {
      const seed = defaultSeedForPort(entry.host, entry.port);
      if (seed) seeds.push(seed);
    }
  }
  const allowedPortSet =
    options.allowedPorts !== undefined
      ? new Set([...options.allowedPorts].map(Number))
      : new Set(WEB_PORTS);
  if (options.allowedPorts === undefined && explicitSeeds) {
    for (const seed of seeds) {
      try {
        const parsed = new URL(seed);
        const port = parsed.port
          ? Number(parsed.port)
          : parsed.protocol === "https:"
            ? 443
            : 80;
        if (Number.isInteger(port) && port > 0 && port <= 65535) allowedPortSet.add(port);
      } catch {
        /* invalid seeds are ignored by the crawler */
      }
    }
  }

  const httpCollector = createHttpFindingCollector();
  const reach = new Map();
  const touchReach = (host) => {
    if (!reach.has(host)) {
      reach.set(host, {
        httpResponded: false,
        httpFinalProtocol: null,
        httpPort: 80,
        httpsResponded: false,
      });
    }
    return reach.get(host);
  };
  const onPage = (pageInfo) => {
    let finalUrl;
    try {
      finalUrl = new URL(pageInfo.url);
    } catch {
      return;
    }
    const finalHost = finalUrl.hostname.toLowerCase();
    if (pageInfo.requestedUrl) {
      try {
        const requested = new URL(pageInfo.requestedUrl);
        const reqHost = requested.hostname.toLowerCase();
        const state = touchReach(reqHost);
        const reqPort = requested.port
          ? Number(requested.port)
          : requested.protocol === "https:"
            ? 443
            : 80;
        if (requested.protocol === "http:") {
          state.httpResponded = true;
          state.httpFinalProtocol = finalUrl.protocol;
          state.httpPort = reqPort;
        } else if (requested.protocol === "https:") {
          state.httpsResponded = true;
        }
      } catch {
        /* sanitized URLs always parse */
      }
    }
    if (finalHost) {
      httpCollector.add({
        url: pageInfo.url,
        headers: pageInfo.headers,
        protocol: finalUrl.protocol,
        status: pageInfo.status,
      });
    }
  };

  const crawl = await crawlSite({
    root,
    seeds,
    resolver,
    allowPrivate,
    allowedPorts: allowedPortSet,
    maxPages,
    maxDepth,
    timeoutMs: requestTimeoutMs,
    delayMs,
    maxBytes,
    maxRedirects,
    requestBudget: maxRequests,
    budget,
    dnsBudget,
    hostBudget,
    request,
    onPage,
  });
  for (const reason of crawl.coverage.reasons) addReason(reason);
  allFindings.push(...httpCollector.findings());

  // 5. Sensitive path exposures once per reachable origin (boolean signatures only).
  let sensitiveErrors = 0;
  let sensitiveBlocked = 0;
  let budgetExhausted = false;
  const origins = [...new Set([...crawl.origins])].sort();
  let sensitiveRequests = 0;
  for (const origin of origins) {
    for (const spec of SENSITIVE_PATHS) {
      if (budget.remaining <= 0) {
        addReason("request-budget");
        budgetExhausted = true;
        break;
      }
      if (sensitiveRequests > 0 && delayMs > 0) await sleep(delayMs);
      sensitiveRequests++;
      const response = await fetchWithRedirects({
        url: `${origin}${spec.path}`,
        root,
        resolver,
        allowPrivate,
        allowedPorts: allowedPortSet,
        method: "GET",
        maxBytes: Math.min(64 * 1024, maxBytes),
        timeoutMs: requestTimeoutMs,
        maxRedirects: 0,
        budget,
        dnsBudget,
        hostBudget,
        request,
      });
      if (!response.ok) {
        if (
          response.reason === "request-budget" ||
          response.reason === "dns-query-budget"
        ) {
          addReason(response.reason);
          budgetExhausted = true;
          break;
        }
        if (response.blocked) {
          sensitiveBlocked++;
          addReason(response.reason || "blocked-address");
        } else {
          sensitiveErrors++;
          addReason("request-error");
        }
        continue;
      }
      if (
        detectSensitivePath(spec.path, {
          status: response.status,
          body: response.body,
        })
      ) {
        allFindings.push(
          sensitivePathFinding(spec.path, { origin, status: response.status }),
        );
      }
    }
    if (budgetExhausted) break;
  }

  // 6. HTTP without redirect to HTTPS when HTTPS works.
  for (const host of [...reach.keys()].sort()) {
    const state = reach.get(host);
    if (!state.httpResponded || !state.httpsResponded) continue;
    allFindings.push(
      ...httpUpgradeFindings({
        host,
        port: state.httpPort,
        httpResponded: state.httpResponded,
        httpFinalProtocol: state.httpFinalProtocol,
        httpsResponded: state.httpsResponded,
      }),
    );
  }

  const finalized = finalizeFindings(allFindings, MAX_FINDINGS);
  if (finalized.truncated) addReason("findings-cap");
  const reasonList = [...new Set(reasons)].sort();
  const completedAt = nowFn().toISOString();
  const coverage = {
    status: reasonList.length ? "partial" : "complete",
    reasons: reasonList,
    wildcardDns: enumeration.wildcard,
    dnsQueries: dnsBudget.used,
    dnsExcludedHosts: enumeration.excluded,
    hostsDiscovered: hosts.length,
    hostsTracked: trackedHosts.size,
    portsChecked: portScan.tested,
    openPortsFound: openPorts.length,
    pagesFetched: crawl.pages.length,
    requestsUsed: budget.used,
    requestsLimit: budget.limit,
    excludedLinks: crawl.excludedLinks,
    excludedRedirects: crawl.excludedRedirects,
    requestErrors: crawl.errors + sensitiveErrors,
    blockedRequests: crawl.blocked + sensitiveBlocked,
    findingsTotal: finalized.totalBeforeCap,
    findingsIncluded: finalized.findings.length,
    findingsTruncated: finalized.truncated,
    limits: {
      maxHosts,
      maxAddressesPerHost: MAX_ADDRESSES_PER_HOST,
      maxDnsQueries,
      maxPages,
      maxDepth,
      maxRequests,
      maxRedirects,
      maxBytes,
      portTimeoutMs,
      requestTimeoutMs,
      portConcurrency,
      delayMs,
    },
  };

  const openPortAssets = openPorts.map((entry) => ({
    host: entry.host,
    port: entry.port,
    service: serviceForPort(entry.port),
  }));
  const data = {
    scanId,
    startedAt,
    completedAt,
    root,
    allowPrivate,
    authorization: {
      authorizedBy: safeText(authorizedBy, 120),
      authorizedAt: startedAt,
      attestation: ATTESTATION_TEXT,
    },
    coverage,
    hosts: hosts.map((entry) => entry.host),
    openPorts: openPortAssets,
    pages: crawl.pages,
    findings: finalized.findings,
  };
  const artifacts = buildArtifacts(data);
  let files = null;
  if (write) files = await writeArtifacts(outDir, artifacts);
  return {
    scanId,
    files,
    outDir: write ? outDir : null,
    report: artifacts.json,
    artifacts,
  };
}
