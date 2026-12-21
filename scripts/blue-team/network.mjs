import { randomBytes } from "node:crypto";
import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net, { isIP } from "node:net";
import tls from "node:tls";
import {
  MAX_ADDRESSES_PER_HOST,
  inScope,
  isIpAllowed,
  normalizeHost,
  safeText,
  sanitizeUrl,
  validateResolvedAddresses,
} from "./scope.mjs";

export const DEFAULT_PORTS = Object.freeze([
  21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 587, 993, 995,
  1433, 1521, 2049, 3306, 3389, 5432, 6379, 8080, 8443, 9200, 27017,
]);
export const MAX_PORTS = 64;
export const MAX_CRAWL_PAGES = 25;
export const MAX_HOSTS = 20;
export const MAX_DNS_QUERIES = 64;
export const MAX_REQUESTS = 150;
export const MAX_BYTES = 256 * 1024;
export const MAX_REDIRECTS = 4;
export const MAX_PORT_CONCURRENCY = 8;

// Root, www and 40 common labels. Deliberately small to bound DNS queries.
export const COMMON_LABELS = Object.freeze([
  "www", "mail", "api", "app", "dev", "staging", "stage", "test", "admin",
  "portal", "blog", "shop", "store", "cdn", "static", "assets", "media",
  "images", "docs", "support", "help", "status", "vpn", "remote", "git",
  "gitlab", "jenkins", "ci", "auth", "login", "sso", "dashboard", "internal",
  "intranet", "m", "mobile", "beta", "demo", "sandbox", "webmail",
]);

export function createBudget(limit = MAX_REQUESTS) {
  const cap = Number.isInteger(limit) && limit > 0 ? Math.min(limit, MAX_REQUESTS) : MAX_REQUESTS;
  let used = 0;
  return {
    limit: cap,
    get used() {
      return used;
    },
    get remaining() {
      return cap - used;
    },
    take() {
      if (used >= cap) return false;
      used++;
      return true;
    },
  };
}

export function parsePorts(input, { cap = MAX_PORTS } = {}) {
  if (input === undefined || input === null || input === "") return [...DEFAULT_PORTS];
  const out = [];
  const seen = new Set();
  const push = (port) => {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error("Port must be an integer between 1 and 65535");
    }
    if (!seen.has(port)) {
      seen.add(port);
      out.push(port);
    }
  };
  if (Array.isArray(input)) {
    for (const value of input) {
      if (typeof value !== "number") throw new Error("Port list must contain integers");
      push(value);
    }
  } else if (typeof input === "string") {
    for (const raw of input.split(",")) {
      const part = raw.trim();
      if (!part) throw new Error("Empty port entry");
      if (part.includes("-")) {
        const pieces = part.split("-");
        if (pieces.length !== 2 || !/^\d+$/.test(pieces[0]) || !/^\d+$/.test(pieces[1])) {
          throw new Error("Invalid port range");
        }
        const start = Number(pieces[0]);
        const end = Number(pieces[1]);
        if (start > end) throw new Error("Invalid port range");
        if (end - start + 1 > cap) throw new Error(`Port range exceeds cap of ${cap}`);
        for (let port = start; port <= end; port++) push(port);
      } else {
        if (!/^\d+$/.test(part)) throw new Error("Invalid port");
        push(Number(part));
      }
    }
  } else {
    throw new Error("Invalid ports value");
  }
  if (!out.length) throw new Error("Port list is empty");
  if (out.length > cap) throw new Error(`Too many ports (cap ${cap})`);
  return out;
}

export async function defaultResolver(hostname) {
  const rows = await dns.lookup(hostname, { all: true, verbatim: true });
  return rows.map((row) => row.address);
}

function normalizeResolverResult(result) {
  if (!Array.isArray(result)) return [];
  return result
    .map((row) => (typeof row === "string" ? row.trim() : row && typeof row.address === "string" ? row.address.trim() : ""))
    .filter(Boolean);
}

function isNotFoundError(error) {
  const code = error && typeof error === "object" ? error.code : null;
  return ["ENOTFOUND", "ENODATA", "NXDOMAIN", "NODATA"].includes(code);
}

export async function enumerateHosts({
  root,
  resolver = defaultResolver,
  allowPrivate = false,
  maxHosts = MAX_HOSTS,
  maxQueries = MAX_DNS_QUERIES,
  wildcardLabel = null,
} = {}) {
  if (typeof resolver !== "function") throw new Error("resolver must be a function");
  const hostCap = Math.max(1, Math.min(MAX_HOSTS, Number.isInteger(maxHosts) ? maxHosts : MAX_HOSTS));
  const queryCap = Math.max(1, Math.min(MAX_DNS_QUERIES, Number.isInteger(maxQueries) ? maxQueries : MAX_DNS_QUERIES));
  const reasons = [];
  const addReason = (reason) => {
    if (!reasons.includes(reason)) reasons.push(reason);
  };
  const candidates = [];
  const seenCandidates = new Set();
  const addCandidate = (hostname) => {
    if (!seenCandidates.has(hostname)) {
      seenCandidates.add(hostname);
      candidates.push(hostname);
    }
  };
  addCandidate(root);
  for (const label of COMMON_LABELS) addCandidate(`${label}.${root}`);

  let queries = 0;
  let wildcard = false;
  let errors = 0;
  const query = async (hostname) => {
    queries++;
    try {
      return normalizeResolverResult(await resolver(hostname));
    } catch (error) {
      if (isNotFoundError(error)) return [];
      errors++;
      addReason("dns-error");
      return [];
    }
  };

  if (queries < queryCap) {
    const label = wildcardLabel || `wildcard-${randomBytes(6).toString("hex")}.${root}`;
    const wildcardAddresses = await query(label);
    if (wildcardAddresses.length) {
      wildcard = true;
      addReason("wildcard-dns");
    }
  }

  const list = wildcard ? candidates.slice(0, 2) : candidates;
  const hosts = [];
  let excluded = 0;
  for (let index = 0; index < list.length; index++) {
    const hostname = list[index];
    if (hosts.length >= hostCap) {
      if (index < list.length) addReason("host-cap");
      break;
    }
    if (queries >= queryCap) {
      addReason("dns-query-cap");
      break;
    }
    const addresses = await query(hostname);
    if (!addresses.length) continue;
    const validation = validateResolvedAddresses(addresses, { allowPrivate });
    if (!validation.ok) {
      excluded++;
      addReason(validation.reason);
      continue;
    }
    if (validation.truncated) addReason("address-cap");
    hosts.push({ host: hostname, addresses: validation.allowed });
  }
  if (wildcard) addReason("wildcard-dns");
  return {
    hosts,
    wildcard,
    queries,
    excluded,
    errors,
    coverage: { status: reasons.length ? "partial" : "complete", reasons },
  };
}

function tcpProbe(address, port, timeoutMs = 800) {
  return new Promise((resolve) => {
    let socket;
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      if (socket) {
        socket.removeAllListeners();
        socket.destroy();
      }
      resolve(ok);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    try {
      socket = netConnect(address, port);
    } catch {
      finish(false);
      return;
    }
    socket.once("connect", () => finish(true));
    socket.once("error", () => finish(false));
  });
}

function netConnect(address, port) {
  return net.connect({ host: address, port });
}

export async function scanPorts({
  hosts,
  ports = [...DEFAULT_PORTS],
  allowPrivate = false,
  timeoutMs = 800,
  concurrency = MAX_PORT_CONCURRENCY,
  connect = tcpProbe,
} = {}) {
  const portList = parsePorts(ports);
  const hostList = Array.isArray(hosts) ? hosts : [];
  const timeout = Math.max(50, Math.min(5000, Number.isFinite(timeoutMs) ? Math.floor(timeoutMs) : 800));
  const workers = Math.max(1, Math.min(MAX_PORT_CONCURRENCY, Number.isInteger(concurrency) ? concurrency : MAX_PORT_CONCURRENCY));
  const tasks = [];
  let skipped = 0;
  for (const item of hostList) {
    const host = normalizeHost(item?.host);
    const addresses = Array.isArray(item?.addresses)
      ? item.addresses.slice(0, MAX_ADDRESSES_PER_HOST)
      : [];
    for (const port of portList) tasks.push({ host, addresses, port });
  }
  const open = [];
  let tested = 0;
  let next = 0;
  const worker = async () => {
    for (;;) {
      const index = next++;
      if (index >= tasks.length) return;
      const task = tasks[index];
      let connected = false;
      for (const address of task.addresses) {
        if (!isIpAllowed(address, { allowPrivate })) {
          skipped++;
          continue;
        }
        tested++;
        let ok = false;
        try {
          ok = await connect(address, task.port, timeout);
        } catch {
          ok = false;
        }
        if (ok) {
          open.push({ host: task.host, address, port: task.port });
          connected = true;
          break;
        }
      }
      if (connected) continue;
    }
  };
  await Promise.all(Array.from({ length: Math.min(workers, tasks.length) }, () => worker()));
  open.sort((a, b) => cmp(a.host, b.host) || a.port - b.port || cmp(a.address, b.address));
  return { open, tested, skipped, portsChecked: portList, coverageBlocked: skipped > 0 };
}

function cmp(a, b) {
  return a < b ? -1 : a > b ? 1 : 0;
}

function requestOnce({ url, address, method, maxBytes, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === "https:";
    const lib = isHttps ? https : http;
    const host = normalizeHost(url.hostname);
    const port = url.port ? Number(url.port) : isHttps ? 443 : 80;
    const family = isIP(address) === 6 ? 6 : 4;
    let settled = false;
    let timer = null;
    let req = null;
    const cleanup = () => {
      if (timer) clearTimeout(timer);
      timer = null;
    };
    const fail = (error) => {
      if (settled) return;
      settled = true;
      cleanup();
      try {
        req?.destroy();
      } catch {
        /* ignore */
      }
      reject(error);
    };
    const succeed = (value) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(value);
    };
    const options = {
      protocol: url.protocol,
      hostname: host,
      port,
      path: url.pathname || "/",
      method,
      agent: false,
      headers: {
        "User-Agent": "AegisBlueTeam/0.1",
        Accept: "*/*",
        Connection: "close",
      },
      lookup: (hostname, opts, cb) => {
        if (typeof opts === "function") {
          cb = opts;
          opts = {};
        }
        if (opts && opts.all) cb(null, [{ address, family }]);
        else cb(null, address, family);
      },
    };
    if (isHttps) {
      options.servername = host;
      options.rejectUnauthorized = true;
    }
    try {
      req = lib.request(options, (res) => {
        const chunks = [];
        let stored = 0;
        let total = 0;
        let truncated = false;
        const finish = () => {
          succeed({
            status: res.statusCode ?? 0,
            headers: res.headers,
            body: Buffer.concat(chunks, stored),
            truncated,
            bytesRead: total,
          });
        };
        res.on("data", (chunk) => {
          if (settled) return;
          const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          total += buf.length;
          if (stored < maxBytes) {
            const take = Math.min(buf.length, maxBytes - stored);
            if (take > 0) {
              chunks.push(buf.subarray(0, take));
              stored += take;
            }
            if (take < buf.length) truncated = true;
          } else if (buf.length > 0) {
            truncated = true;
          }
          if (truncated) {
            try {
              res.destroy();
              req.destroy();
            } catch {
              /* ignore */
            }
            finish();
          }
        });
        res.on("end", finish);
        res.on("error", (error) => {
          if (!settled) fail(error);
        });
        res.on("aborted", () => {
          if (!settled) fail(new Error("Response aborted"));
        });
      });
    } catch (error) {
      fail(error);
      return;
    }
    req.on("error", (error) => fail(error));
    timer = setTimeout(() => fail(new Error("Request timeout")), timeoutMs);
    req.end();
  });
}

function effectivePort(url) {
  if (url.port) return Number(url.port);
  return url.protocol === "https:" ? 443 : 80;
}

function cleanUrl(url) {
  const host = normalizeHost(url.hostname);
  const port = url.port ? `:${url.port}` : "";
  return new URL(`${url.protocol}//${host}${port}${url.pathname || "/"}`);
}

function allowedPortSet(allowedPorts) {
  if (!allowedPorts) return null;
  if (allowedPorts instanceof Set) return allowedPorts;
  if (Array.isArray(allowedPorts)) return new Set(allowedPorts.map(Number));
  return allowedPorts;
}

export async function fetchWithRedirects({
  url,
  root,
  resolver = defaultResolver,
  allowPrivate = false,
  allowedPorts = null,
  method = "GET",
  maxBytes = MAX_BYTES,
  timeoutMs = 5000,
  maxRedirects = MAX_REDIRECTS,
  budget = null,
  dnsBudget = null,
  hostBudget = null,
  request = requestOnce,
}) {
  if (method !== "GET" && method !== "HEAD") {
    throw new Error("Only GET and HEAD requests are allowed");
  }
  if (typeof resolver !== "function") throw new Error("resolver must be a function");
  const byteCap = Math.max(0, Math.min(MAX_BYTES, Number.isFinite(maxBytes) ? Math.floor(maxBytes) : MAX_BYTES));
  const timeout = Math.max(50, Math.min(30000, Number.isFinite(timeoutMs) ? Math.floor(timeoutMs) : 5000));
  const redirectCap = Math.max(0, Math.min(5, Number.isInteger(maxRedirects) ? maxRedirects : MAX_REDIRECTS));
  const portAllow = allowedPortSet(allowedPorts);
  const redirects = [];
  let initialSafe = null;
  let lastSafe = null;
  let addressTruncated = false;

  let current;
  try {
    current = new URL(String(url));
  } catch {
    return { ok: false, blocked: true, reason: "invalid-url", redirects: [] };
  }
  if (current.username || current.password) {
    return { ok: false, blocked: true, reason: "credentials-not-allowed", redirects: [] };
  }
  if (current.protocol !== "http:" && current.protocol !== "https:") {
    return { ok: false, blocked: true, reason: "invalid-protocol", redirects: [] };
  }
  const initialHost = normalizeHost(current.hostname);
  if (isIP(initialHost)) {
    return { ok: false, blocked: true, reason: "ip-literal-url", redirects: [] };
  }
  if (!inScope(initialHost, root)) {
    return { ok: false, blocked: true, reason: "out-of-scope", redirects: [] };
  }
  current = cleanUrl(current);
  initialSafe = sanitizeUrl(current, { root });
  lastSafe = initialSafe;

  for (let hop = 0; ; hop++) {
    const host = normalizeHost(current.hostname);
    if (current.username || current.password) {
      return { ok: false, blocked: true, excluded: hop > 0, reason: "credentials-not-allowed", redirects, requestedUrl: initialSafe };
    }
    if (current.protocol !== "http:" && current.protocol !== "https:") {
      return { ok: false, blocked: true, excluded: hop > 0, reason: "invalid-protocol", redirects, requestedUrl: initialSafe };
    }
    if (isIP(host)) {
      return { ok: false, blocked: true, excluded: hop > 0, reason: "ip-literal-url", redirects, requestedUrl: initialSafe };
    }
    if (!inScope(host, root)) {
      return {
        ok: false,
        blocked: true,
        excluded: hop > 0,
        reason: hop > 0 ? "off-scope-redirect" : "out-of-scope",
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    const port = effectivePort(current);
    if (portAllow && !portAllow.has(port)) {
      return {
        ok: false,
        blocked: true,
        excluded: hop > 0,
        reason: "port-not-allowed",
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    if (hostBudget && !hostBudget.allow(host)) {
      return {
        ok: false,
        blocked: true,
        excluded: hop > 0,
        reason: "host-cap",
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    if (budget && !budget.take()) {
      return {
        ok: false,
        blocked: true,
        reason: "request-budget",
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    if (dnsBudget && !dnsBudget.take()) {
      return {
        ok: false,
        blocked: true,
        reason: "dns-query-budget",
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    let addresses;
    try {
      addresses = normalizeResolverResult(await resolver(host));
    } catch (error) {
      if (isNotFoundError(error) || (error && typeof error === "object" && !error.code)) {
        return {
          ok: false,
          error: safeText(error?.code || error?.message || "dns-error", 120),
          dnsError: true,
          redirects,
          requestedUrl: initialSafe,
          lastUrl: lastSafe,
        };
      }
      return {
        ok: false,
        error: safeText(error?.code || error?.message || "dns-error", 120),
        dnsError: true,
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    const validation = validateResolvedAddresses(addresses, { allowPrivate });
    if (!validation.ok) {
      return {
        ok: false,
        blocked: true,
        excluded: hop > 0,
        reason: validation.reason,
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    if (validation.truncated) addressTruncated = true;
    const address = validation.allowed[0];
    let response;
    try {
      response = await request({ url: current, address, method, maxBytes: byteCap, timeoutMs: timeout });
    } catch (error) {
      return {
        ok: false,
        error: safeText(error?.code || error?.message || "request-error", 120),
        redirects,
        requestedUrl: initialSafe,
        lastUrl: lastSafe,
      };
    }
    const safeCurrent = sanitizeUrl(current, { root });
    const status = response.status;
    const locationHeader = response.headers?.location;
    if (status >= 300 && status < 400 && typeof locationHeader === "string" && locationHeader) {
      if (redirectCap === 0 || redirects.length >= redirectCap) {
        return {
          ok: true,
          requestedUrl: initialSafe,
          url: safeCurrent,
          status,
          headers: response.headers,
          body: response.body,
          truncated: response.truncated,
          bytesRead: response.bytesRead,
          redirects,
          redirectLimitReached: redirectCap === 0 ? false : true,
          hops: redirects.length,
        };
      }
      let next;
      try {
        next = new URL(locationHeader, current);
      } catch {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "invalid-redirect",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      if (next.username || next.password) {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "invalid-redirect",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      if (next.protocol !== "http:" && next.protocol !== "https:") {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "invalid-redirect",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      const nextHost = normalizeHost(next.hostname);
      if (isIP(nextHost) || !inScope(nextHost, root)) {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "off-scope-redirect",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      const nextPort = effectivePort(next);
      if (portAllow && !portAllow.has(nextPort)) {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "port-not-allowed",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      const nextClean = cleanUrl(next);
      const nextSafe = sanitizeUrl(nextClean, { root });
      if (!nextSafe) {
        return {
          ok: false,
          blocked: true,
          excluded: true,
          reason: "invalid-redirect",
          redirects,
          requestedUrl: initialSafe,
          lastUrl: safeCurrent,
        };
      }
      redirects.push({ status, from: safeCurrent, to: nextSafe });
      lastSafe = safeCurrent;
      current = nextClean;
      continue;
    }
    return {
      ok: true,
      requestedUrl: initialSafe,
      url: safeCurrent,
      status,
      headers: response.headers,
      body: response.body,
      truncated: response.truncated,
      bytesRead: response.bytesRead,
      redirects,
      redirectLimitReached: false,
      hops: redirects.length,
      addressTruncated,
    };
  }
}

// Pure metadata helper so TLS classification can be unit-tested without certs.
export function summarizeTlsPeer({
  host,
  cert = {},
  authorized = false,
  authorizationError = null,
  protocol = null,
  now = Date.now(),
  checkServerIdentity = tls.checkServerIdentity,
} = {}) {
  const hostname = normalizeHost(host);
  const validToMs = cert && cert.valid_to ? Date.parse(cert.valid_to) : NaN;
  const hasValidTo = Number.isFinite(validToMs);
  const daysRemaining = hasValidTo ? Math.floor((validToMs - now) / 86400000) : null;
  let identityError = null;
  if (!cert || Object.keys(cert).length === 0) {
    identityError = "no certificate presented";
  } else {
    try {
      const error = checkServerIdentity(hostname, cert);
      if (error) identityError = safeText(error.message || String(error), 120);
    } catch (error) {
      identityError = safeText(error?.message || String(error), 120);
    }
  }
  return {
    connected: true,
    authorized: authorized === true,
    authorizationError:
      authorized === true
        ? null
        : safeText(String(authorizationError || "certificate authorization failed"), 160),
    hostnameMismatch: Boolean(identityError),
    identityError,
    validTo: hasValidTo ? new Date(validToMs).toISOString() : null,
    daysRemaining,
    expiringSoon: daysRemaining !== null && daysRemaining <= 30,
    protocol: safeText(String(protocol || ""), 32) || null,
  };
}

export function inspectTls({
  host,
  address,
  port = 443,
  timeoutMs = 5000,
  allowPrivate = false,
  now = Date.now(),
  checkServerIdentity = tls.checkServerIdentity,
}) {
  return new Promise((resolve) => {
    if (!isIpAllowed(address, { allowPrivate })) {
      resolve({ connected: false, blocked: true, reason: "blocked-address" });
      return;
    }
    const hostname = normalizeHost(host);
    const timeout = Math.max(50, Math.min(30000, Number.isFinite(timeoutMs) ? Math.floor(timeoutMs) : 5000));
    let settled = false;
    let socket = null;
    let timer = null;
    const done = (value) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (socket) {
        socket.removeAllListeners();
        socket.destroy();
      }
      resolve(value);
    };
    timer = setTimeout(() => done({ connected: false, reason: "timeout" }), timeout);
    try {
      socket = tls.connect({
        host: address,
        port,
        servername: hostname,
        rejectUnauthorized: false,
        timeout,
      });
    } catch (error) {
      done({ connected: false, reason: safeText(error?.message || "tls-error", 120) });
      return;
    }
    socket.once("secureConnect", () => {
      try {
        done(
          summarizeTlsPeer({
            host: hostname,
            cert: socket.getPeerCertificate() || {},
            authorized: socket.authorized,
            authorizationError: socket.authorizationError,
            protocol: socket.getProtocol?.(),
            now,
            checkServerIdentity,
          }),
        );
      } catch (error) {
        done({ connected: false, reason: safeText(error?.message || "tls-inspection-error", 120) });
      }
    });
    socket.once("error", (error) => {
      done({ connected: false, reason: safeText(error?.code || error?.message || "tls-error", 120) });
    });
  });
}

const HREF_RE = /\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'<>`]+))/gi;

export function extractHrefs(html, limit = 500) {
  const out = [];
  const text = String(html ?? "");
  const re = new RegExp(HREF_RE.source, "gi");
  let match;
  while (out.length < limit && (match = re.exec(text))) {
    const raw = (match[1] ?? match[2] ?? match[3] ?? "").trim();
    if (raw) out.push(raw.replace(/&amp;/gi, "&"));
  }
  return out;
}

function canonicalLink(raw, baseUrl, root) {
  let url;
  try {
    url = baseUrl ? new URL(raw, baseUrl) : new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  if (url.username || url.password) return null;
  const host = normalizeHost(url.hostname);
  if (!host || isIP(host)) return null;
  if (!inScope(host, root)) return { offScope: true };
  const clean = cleanUrl(url);
  return { url: clean, canonical: sanitizeUrl(clean, { root }) };
}

function defaultSleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export async function crawlSite({
  root,
  seeds = [],
  resolver = defaultResolver,
  allowPrivate = false,
  allowedPorts = null,
  maxPages = MAX_CRAWL_PAGES,
  maxDepth = 2,
  timeoutMs = 5000,
  delayMs = 100,
  maxBytes = MAX_BYTES,
  maxRedirects = MAX_REDIRECTS,
  requestBudget = MAX_REQUESTS,
  budget = null,
  dnsBudget = null,
  hostBudget = null,
  request = requestOnce,
  onPage = null,
  sleep = defaultSleep,
} = {}) {
  if (typeof resolver !== "function") throw new Error("resolver must be a function");
  const pageCap = Math.max(1, Math.min(MAX_CRAWL_PAGES, Number.isInteger(maxPages) ? maxPages : MAX_CRAWL_PAGES));
  const depthCap = Math.max(0, Math.min(2, Number.isInteger(maxDepth) ? maxDepth : 2));
  const delay = Math.max(0, Math.min(2000, Number.isFinite(delayMs) ? Math.floor(delayMs) : 100));
  const byteCap = Math.max(0, Math.min(MAX_BYTES, Number.isFinite(maxBytes) ? Math.floor(maxBytes) : MAX_BYTES));
  const timeout = Math.max(50, Math.min(30000, Number.isFinite(timeoutMs) ? Math.floor(timeoutMs) : 5000));
  const redirectCap = Math.max(0, Math.min(5, Number.isInteger(maxRedirects) ? maxRedirects : MAX_REDIRECTS));
  const sharedBudget = budget || createBudget(requestBudget);
  const reasons = [];
  const addReason = (reason) => {
    if (reason && !reasons.includes(reason)) reasons.push(reason);
  };
  const queue = [];
  const seen = new Set();
  const enqueue = (raw, depth, base) => {
    const canonical = canonicalLink(raw, base, root);
    if (!canonical) return null;
    if (canonical.offScope) return { offScope: true };
    if (depth > depthCap) return null;
    if (seen.has(canonical.canonical)) return null;
    seen.add(canonical.canonical);
    queue.push({ url: canonical.url, canonical: canonical.canonical, depth });
    return { queued: true };
  };

  let excludedLinks = 0;
  let excludedRedirectCount = 0;
  let errors = 0;
  let blocked = 0;
  let pagesVisited = 0;
  const pages = [];
  const pageSet = new Set();
  const origins = new Set();
  let head = 0;
  let attempts = 0;
  let partialStop = false;

  for (const seed of Array.isArray(seeds) ? seeds : []) {
    const outcome = enqueue(String(seed), 0, null);
    if (outcome && outcome.offScope) excludedLinks++;
  }

  while (head < queue.length && pagesVisited < pageCap) {
    const item = queue[head++];
    pagesVisited++;
    if (attempts > 0 && delay > 0) await sleep(delay);
    attempts++;
    const result = await fetchWithRedirects({
      url: item.url.href,
      root,
      resolver,
      allowPrivate,
      allowedPorts,
      method: "GET",
      maxBytes: byteCap,
      timeoutMs: timeout,
      maxRedirects: redirectCap,
      budget: sharedBudget,
      dnsBudget,
      hostBudget,
      request,
    });
    if (!result.ok) {
      if (result.reason === "request-budget" || result.reason === "dns-query-budget") {
        addReason(result.reason);
        partialStop = true;
        break;
      }
      if (result.blocked) {
        if (result.excluded) {
          excludedRedirectCount++;
          if (result.reason === "host-cap" || result.reason === "address-cap") {
            addReason(result.reason);
          }
        } else {
          blocked++;
          addReason(result.reason || "blocked-address");
        }
        continue;
      }
      errors++;
      addReason("request-error");
      continue;
    }
    if (result.redirectLimitReached) addReason("redirect-limit");
    if (result.truncated) addReason("body-truncated");
    if (result.addressTruncated) addReason("address-cap");

    const finalUrl = result.url;
    if (finalUrl && !pageSet.has(finalUrl)) {
      pageSet.add(finalUrl);
      pages.push({ url: finalUrl, status: result.status });
    }
    if (result.requestedUrl) {
      try {
        origins.add(new URL(result.requestedUrl).origin);
      } catch {
        /* sanitized URL always parses */
      }
    }
    if (finalUrl) {
      try {
        origins.add(new URL(finalUrl).origin);
      } catch {
        /* sanitized URL always parses */
      }
    }
    if (typeof onPage === "function") {
      await onPage({
        url: finalUrl,
        requestedUrl: result.requestedUrl,
        status: result.status,
        headers: result.headers,
        body: result.body,
        truncated: result.truncated,
        redirects: result.redirects,
        redirectLimitReached: result.redirectLimitReached,
        depth: item.depth,
      });
    }
    const contentType = String(result.headers?.["content-type"] || "").toLowerCase();
    const looksHtml = !contentType || contentType.includes("text/html") || contentType.includes("application/xhtml");
    if (item.depth < depthCap && looksHtml) {
      const text = result.body.toString("utf8");
      for (const href of extractHrefs(text)) {
        const outcome = enqueue(href, item.depth + 1, item.url);
        if (outcome && outcome.offScope) excludedLinks++;
      }
    }
  }
  if (head < queue.length && pagesVisited >= pageCap) addReason("page-cap");
  if (partialStop) {
    // reason already recorded
  }
  const sortedOrigins = [...origins].sort();
  return {
    pages,
    origins: sortedOrigins,
    excludedLinks,
    excludedRedirects: excludedRedirectCount,
    errors,
    blocked,
    pagesVisited,
    budgetUsed: sharedBudget.used,
    budgetLimit: sharedBudget.limit,
    coverage: { status: reasons.length ? "partial" : "complete", reasons },
  };
}
