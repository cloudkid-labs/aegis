import { afterEach, describe, expect, it } from "vitest";
import http from "node:http";
import net from "node:net";
import {
  DEFAULT_PORTS,
  createBudget,
  crawlSite,
  enumerateHosts,
  fetchWithRedirects,
  inspectTls,
  parsePorts,
  scanPorts,
  summarizeTlsPeer,
} from "./network.mjs";

const servers = [];

afterEach(async () => {
  while (servers.length) {
    const server = servers.pop();
    server.closeAllConnections?.();
    await new Promise((resolve) => server.close(() => resolve()));
  }
});

function listenHttp(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    servers.push(server);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

function listenTcp() {
  return new Promise((resolve) => {
    const server = net.createServer();
    servers.push(server);
    server.listen(0, "127.0.0.1", () => {
      resolve({ server, port: server.address().port });
    });
  });
}

describe("blue team port parsing", () => {
  it("returns bounded defaults and parses comma/range lists", () => {
    expect(parsePorts(undefined)).toEqual([...DEFAULT_PORTS]);
    expect(parsePorts("80,443,8000-8002,443")).toEqual([80, 443, 8000, 8001, 8002]);
    expect(parsePorts([443, 80, 80])).toEqual([443, 80]);
    expect(() => parsePorts("0")).toThrow();
    expect(() => parsePorts("70000")).toThrow();
    expect(() => parsePorts("80-")).toThrow();
    expect(() => parsePorts("1-65")).toThrow();
    expect(() => parsePorts("80,,443")).toThrow();
    const tooMany = Array.from({ length: 65 }, (_, index) => index + 1);
    expect(() => parsePorts(tooMany)).toThrow();
  });
});

describe("blue team DNS enumeration", () => {
  it("bounds hosts and queries and marks partial coverage", async () => {
    const root = "t.example.test";
    const known = new Set([root, `www.${root}`, `api.${root}`, `mail.${root}`]);
    const resolver = async (host) => (known.has(host) ? ["93.184.216.34"] : []);
    const capped = await enumerateHosts({ root, resolver, maxHosts: 1 });
    expect(capped.hosts).toHaveLength(1);
    expect(capped.hosts[0].host).toBe(root);
    expect(capped.coverage.status).toBe("partial");
    expect(capped.coverage.reasons).toContain("host-cap");

    const queryCapped = await enumerateHosts({
      root,
      resolver,
      maxQueries: 2,
      wildcardLabel: `wild.${root}`,
    });
    expect(queryCapped.queries).toBe(2);
    expect(queryCapped.coverage.reasons).toContain("dns-query-cap");
  });

  it("detects wildcard DNS and marks coverage unreliable", async () => {
    const root = "wild.example.test";
    const resolver = async () => ["93.184.216.34"];
    const result = await enumerateHosts({ root, resolver });
    expect(result.wildcard).toBe(true);
    expect(result.coverage.status).toBe("partial");
    expect(result.coverage.reasons).toContain("wildcard-dns");
    expect(result.hosts.map((entry) => entry.host).sort()).toEqual([root, `www.${root}`].sort());
  });

  it("blocks private/loopback answers unless allowPrivate is set", async () => {
    const root = "lab.example.test";
    const resolver = async (host) => (host === root ? ["127.0.0.1"] : []);
    const blocked = await enumerateHosts({ root, resolver });
    expect(blocked.hosts).toHaveLength(0);
    expect(blocked.coverage.reasons).toContain("blocked-address");
    const allowed = await enumerateHosts({ root, resolver, allowPrivate: true });
    expect(allowed.hosts).toEqual([{ host: root, addresses: ["127.0.0.1"] }]);
  });

  it("caps resolved addresses per host at 4 and marks coverage partial", async () => {
    const root = "multi.example.test";
    const addresses = [
      "93.184.216.34",
      "93.184.216.35",
      "93.184.216.36",
      "93.184.216.37",
      "93.184.216.38",
      "93.184.216.39",
    ];
    const resolver = async (host) => (host === root ? addresses : []);
    const result = await enumerateHosts({ root, resolver, maxDnsQueries: 3 });
    expect(result.hosts).toHaveLength(1);
    expect(result.hosts[0].addresses).toEqual(addresses.slice(0, 4));
    expect(result.coverage.status).toBe("partial");
    expect(result.coverage.reasons).toContain("address-cap");
  });
});

describe("blue team TCP port discovery", () => {
  it("finds an open local ephemeral port and not a closed one, honoring IP safety", async () => {
    const open = await listenTcp();
    const temp = await listenTcp();
    const closedPort = temp.port;
    temp.server.closeAllConnections?.();
    await new Promise((resolve) => temp.server.close(() => resolve()));
    servers.splice(servers.indexOf(temp.server), 1);

    const hosts = [{ host: "lab.example.test", addresses: ["127.0.0.1"] }];
    const allowed = await scanPorts({
      hosts,
      ports: [open.port, closedPort],
      allowPrivate: true,
      timeoutMs: 250,
      concurrency: 2,
    });
    expect(allowed.open.map((entry) => entry.port)).toEqual([open.port]);

    let connectCalls = 0;
    const blocked = await scanPorts({
      hosts,
      ports: [open.port],
      allowPrivate: false,
      connect: async () => {
        connectCalls++;
        return true;
      },
    });
    expect(blocked.open).toHaveLength(0);
    expect(connectCalls).toBe(0);
    expect(blocked.skipped).toBeGreaterThan(0);
  });

  it("never exceeds concurrency 8", async () => {
    let active = 0;
    let maxActive = 0;
    const ports = Array.from({ length: 20 }, (_, index) => index + 1);
    const result = await scanPorts({
      hosts: [{ host: "lab.example.test", addresses: ["127.0.0.1"] }],
      ports,
      allowPrivate: true,
      concurrency: 50,
      connect: async () => {
        active++;
        maxActive = Math.max(maxActive, active);
        await new Promise((resolve) => setTimeout(resolve, 5));
        active--;
        return true;
      },
    });
    expect(result.open).toHaveLength(20);
    expect(maxActive).toBeLessThanOrEqual(8);
  });

  it("caps addresses per host during port discovery", async () => {
    const probed = [];
    await scanPorts({
      hosts: [
        {
          host: "multi.example.test",
          addresses: [
            "93.184.216.34",
            "93.184.216.35",
            "93.184.216.36",
            "93.184.216.37",
            "93.184.216.38",
          ],
        },
      ],
      ports: [80],
      connect: async (address) => {
        probed.push(address);
        return false;
      },
    });
    expect(probed).toEqual([
      "93.184.216.34",
      "93.184.216.35",
      "93.184.216.36",
      "93.184.216.37",
    ]);
  });
});

describe("blue team pinned HTTP requests and redirect revalidation", () => {
  it("pins the validated IP while preserving Host and strips query values", async () => {
    const hits = [];
    const { port } = await listenHttp((req, res) => {
      hits.push({ url: req.url, host: req.headers.host, method: req.method });
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    const resolverCalls = [];
    const resolver = async (host) => {
      resolverCalls.push(host);
      return host === "lab.example.test" ? ["127.0.0.1"] : [];
    };
    const result = await fetchWithRedirects({
      url: `http://lab.example.test:${port}/start?token=SYNTHETIC_QUERY_MARKER`,
      root: "lab.example.test",
      resolver,
      allowPrivate: true,
      allowedPorts: [port],
    });
    expect(result.ok).toBe(true);
    expect(result.status).toBe(200);
    expect(result.url).toBe(`http://lab.example.test:${port}/start`);
    expect(result.requestedUrl).toBe(`http://lab.example.test:${port}/start`);
    expect(JSON.stringify(result)).not.toContain("SYNTHETIC_QUERY_MARKER");
    expect(hits).toEqual([
      { url: "/start", host: `lab.example.test:${port}`, method: "GET" },
    ]);
    expect(resolverCalls).toEqual(["lab.example.test"]);

    const blocked = await fetchWithRedirects({
      url: `http://lab.example.test:${port}/start`,
      root: "lab.example.test",
      resolver,
      allowPrivate: false,
      allowedPorts: [port],
    });
    expect(blocked).toMatchObject({ ok: false, blocked: true, reason: "blocked-address" });
    expect(hits).toHaveLength(1);
  });

  it("revalidates redirects per hop: off-scope, metadata and DNS rebinding are never fetched", async () => {
    const hits = [];
    const { port } = await listenHttp((req, res) => {
      hits.push(req.url);
      if (req.url === "/off") {
        res.writeHead(302, { location: `http://evil.example.test:${port}/secret` });
        res.end();
        return;
      }
      if (req.url === "/meta") {
        res.writeHead(302, { location: "/next" });
        res.end();
        return;
      }
      if (req.url === "/rebind") {
        res.writeHead(302, { location: "/rebound" });
        res.end();
        return;
      }
      res.writeHead(200, { "content-type": "text/plain" });
      res.end("ok");
    });
    const allowedPorts = [port];

    const offScopeCalls = [];
    const offScope = await fetchWithRedirects({
      url: `http://lab.example.test:${port}/off`,
      root: "lab.example.test",
      resolver: async (host) => {
        offScopeCalls.push(host);
        return ["127.0.0.1"];
      },
      allowPrivate: true,
      allowedPorts,
    });
    expect(offScope).toMatchObject({
      ok: false,
      blocked: true,
      excluded: true,
      reason: "off-scope-redirect",
    });
    expect(offScopeCalls).not.toContain("evil.example.test");
    expect(JSON.stringify(offScope)).not.toContain("evil.example.test");
    expect(hits).not.toContain("/secret");

    const meta = await fetchWithRedirects({
      url: `http://lab.example.test:${port}/meta`,
      root: "lab.example.test",
      resolver: async () => ["169.254.169.254"],
      allowPrivate: true,
      allowedPorts,
    });
    expect(meta).toMatchObject({ ok: false, blocked: true, reason: "blocked-address" });
    expect(hits).not.toContain("/next");

    let calls = 0;
    const rebind = await fetchWithRedirects({
      url: `http://lab.example.test:${port}/rebind`,
      root: "lab.example.test",
      resolver: async (host) => {
        expect(host).toBe("lab.example.test");
        calls++;
        return calls === 1 ? ["127.0.0.1"] : ["fd00:ec2::254"];
      },
      allowPrivate: true,
      allowedPorts,
    });
    expect(calls).toBe(2);
    expect(rebind).toMatchObject({
      ok: false,
      blocked: true,
      excluded: true,
      reason: "blocked-address",
    });
    expect(rebind.redirects).toHaveLength(1);
    expect(hits).not.toContain("/rebound");

    const methods = [];
    await expect(
      fetchWithRedirects({
        url: `http://lab.example.test:${port}/`,
        root: "lab.example.test",
        resolver: async () => ["127.0.0.1"],
        allowPrivate: true,
        method: "POST",
      }),
    ).rejects.toThrow(/GET and HEAD/);
    expect(methods).toHaveLength(0);
  });

  it("crawls same-scope pages only, bounds pages and respects request budget", async () => {
    const hits = [];
    const { port } = await listenHttp((req, res) => {
      hits.push(req.url);
      res.writeHead(200, { "content-type": "text/html" });
      if (req.url === "/") {
        res.end(`<a href="/a">a</a><a href="/b?token=SECRET">b</a><a href="http://evil.example.test/">x</a>`);
      } else {
        res.end(`<a href="/">home</a><a href="/c">c</a>`);
      }
    });
    const resolver = async (host) => (host === "lab.example.test" ? ["127.0.0.1"] : []);
    const resolverHosts = [];
    const seenPages = [];
    const result = await crawlSite({
      root: "lab.example.test",
      seeds: [`http://lab.example.test:${port}/?token=SECRET`],
      resolver: async (host) => {
        resolverHosts.push(host);
        return resolver(host);
      },
      allowPrivate: true,
      allowedPorts: [port],
      maxPages: 2,
      maxDepth: 2,
      delayMs: 0,
      requestBudget: 50,
      onPage: async (page) => {
        seenPages.push(page.url);
      },
    });
    expect(result.pages).toHaveLength(2);
    expect(result.coverage.status).toBe("partial");
    expect(result.coverage.reasons).toContain("page-cap");
    expect(result.excludedLinks).toBeGreaterThanOrEqual(1);
    expect(resolverHosts).not.toContain("evil.example.test");
    expect(seenPages.every((url) => !url.includes("SECRET"))).toBe(true);
    expect(hits.every((url) => !url.includes("SECRET"))).toBe(true);

    const hitsBefore = hits.length;
    const capped = await crawlSite({
      root: "lab.example.test",
      seeds: [`http://lab.example.test:${port}/`],
      resolver,
      allowPrivate: true,
      allowedPorts: [port],
      maxPages: 5,
      maxDepth: 2,
      delayMs: 0,
      requestBudget: 1,
    });
    expect(capped.coverage.status).toBe("partial");
    expect(capped.coverage.reasons).toContain("request-budget");
    expect(hits.length - hitsBefore).toBe(1);
    expect(capped.budgetUsed).toBe(1);
  });

  it("enforces global DNS/host budgets on crawl and redirects", async () => {
    let hits = 0;
    const { port } = await listenHttp((req, res) => {
      hits++;
      res.writeHead(200, { "content-type": "text/html" });
      res.end(req.url === "/" ? '<a href="/next">next</a>' : "ok");
    });
    const resolverCalls = [];
    const resolver = async (host) => {
      resolverCalls.push(host);
      return host === "lab.example.test" ? ["127.0.0.1"] : [];
    };
    const dnsBudget = { limit: 1, used: 0, take() { if (this.used >= this.limit) return false; this.used++; return true; } };
    const crawl = await crawlSite({
      root: "lab.example.test",
      seeds: [`http://lab.example.test:${port}/`],
      resolver,
      allowPrivate: true,
      allowedPorts: [port],
      maxPages: 5,
      maxDepth: 2,
      delayMs: 0,
      dnsBudget,
      requestBudget: 50,
    });
    expect(crawl.pages).toHaveLength(1);
    expect(crawl.pages[0].url).toBe(`http://lab.example.test:${port}/`);
    expect(crawl.coverage.status).toBe("partial");
    expect(crawl.coverage.reasons).toContain("dns-query-budget");
    expect(resolverCalls).toEqual(["lab.example.test"]);
    expect(hits).toBe(1);

    const hostBudget = {
      hosts: new Set(["lab.example.test"]),
      allow(host) {
        if (this.hosts.has(host)) return true;
        if (this.hosts.size >= 1) return false;
        this.hosts.add(host);
        return true;
      },
    };
    const blockedHost = await fetchWithRedirects({
      url: `http://extra.lab.example.test:${port}/`,
      root: "lab.example.test",
      resolver,
      allowPrivate: true,
      allowedPorts: [port],
      hostBudget,
    });
    expect(blockedHost).toMatchObject({ ok: false, blocked: true, reason: "host-cap" });
    expect(resolverCalls).toEqual(["lab.example.test"]);
  });

  it("summarizes TLS peer metadata without exposing raw certificates", async () => {
    const now = Date.parse("2026-12-15T00:00:00.000Z");
    const cert = {
      valid_to: "Dec 20 00:00:00 2026 GMT",
      subjectaltname: "DNS:lab.example.test",
    };
    const mismatch = summarizeTlsPeer({
      host: "lab.example.test",
      cert,
      authorized: false,
      authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID",
      protocol: "TLSv1.3",
      now,
      checkServerIdentity: () => new Error("Hostname/IP does not match certificate's altnames"),
    });
    expect(mismatch).toMatchObject({
      connected: true,
      authorized: false,
      authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID",
      hostnameMismatch: true,
      identityError: "Hostname/IP does not match certificate's altnames",
      validTo: "2026-12-20T00:00:00.000Z",
      daysRemaining: 5,
      expiringSoon: true,
      protocol: "TLSv1.3",
    });
    const ok = summarizeTlsPeer({
      host: "lab.example.test",
      cert: { valid_to: "Dec 15 00:00:00 2027 GMT" },
      authorized: true,
      authorizationError: null,
      protocol: "TLSv1.3",
      now,
      checkServerIdentity: () => undefined,
    });
    expect(ok).toMatchObject({
      authorized: true,
      authorizationError: null,
      hostnameMismatch: false,
      identityError: null,
      daysRemaining: 365,
      expiringSoon: false,
    });
    expect(JSON.stringify(mismatch)).not.toContain("BEGIN CERTIFICATE");
    const blocked = await inspectTls({
      host: "lab.example.test",
      address: "fd00:0ec2:0:0:0:0:0:254",
      allowPrivate: true,
    });
    expect(blocked).toEqual({
      connected: false,
      blocked: true,
      reason: "blocked-address",
    });
  });

  it("creates bounded budgets", () => {
    const budget = createBudget(2);
    expect(budget.take()).toBe(true);
    expect(budget.take()).toBe(true);
    expect(budget.take()).toBe(false);
    expect(budget.used).toBe(2);
    expect(budget.remaining).toBe(0);
  });
});
