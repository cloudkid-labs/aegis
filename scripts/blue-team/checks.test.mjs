import { describe, expect, it } from "vitest";
import {
  SENSITIVE_PATHS,
  createHttpFindingCollector,
  detectSensitivePath,
  extractVersionToken,
  finalizeFindings,
  httpFindings,
  httpUpgradeFindings,
  portFindings,
  sensitivePathFinding,
  serviceForPort,
  tlsFindings,
} from "./checks.mjs";

const IDENTIFIER_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;

describe("blue team HTTP checks", () => {
  it("reports missing security headers only when absent", () => {
    const missing = httpFindings({
      url: "https://lab.example.test/",
      protocol: "https:",
      headers: {},
    });
    const rules = missing.map((item) => item.ruleId);
    expect(rules).toEqual([
      "missing-strict-transport-security",
      "missing-content-security-policy",
      "missing-x-content-type-options",
      "missing-frame-options",
      "missing-referrer-policy",
    ]);
    expect(missing.every((item) => IDENTIFIER_RE.test(item.ruleId))).toBe(true);
    expect(missing.find((item) => item.ruleId === "missing-strict-transport-security").severity).toBe("medium");

    const present = httpFindings({
      url: "https://lab.example.test/",
      protocol: "https:",
      headers: {
        "strict-transport-security": "max-age=31536000; includeSubDomains",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "strict-origin-when-cross-origin",
      },
    });
    expect(present).toHaveLength(0);

    const frameAncestorsOnly = httpFindings({
      url: "http://lab.example.test/",
      headers: {
        "content-security-policy": "default-src 'self'; frame-ancestors 'self'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
      },
    });
    expect(frameAncestorsOnly).toEqual([]);

    const nonHtml = httpFindings({
      url: "http://lab.example.test/api.json",
      status: 404,
      headers: { "content-type": "application/json" },
    });
    expect(nonHtml.map((item) => item.ruleId)).toEqual([
      "missing-x-content-type-options",
      "missing-referrer-policy",
    ]);
  });

  it("aggregates header, cookie and version findings per origin across pages", () => {
    const collector = createHttpFindingCollector();
    const baseHeaders = {
      "content-type": "text/html",
      "set-cookie": "a=SYNTHETIC_SECRET_ONE; Path=/",
      server: "TestServer/1.2.3",
    };
    collector.add({ url: "https://lab.example.test/", headers: baseHeaders, status: 200 });
    collector.add({
      url: "https://lab.example.test/page2",
      headers: {
        ...baseHeaders,
        "set-cookie": "b=SYNTHETIC_SECRET_TWO; Path=/",
      },
      status: 200,
    });
    collector.add({
      url: "https://other.lab.example.test/",
      headers: { "content-type": "text/html" },
      status: 200,
    });
    const findings = collector.findings();
    const main = findings.filter((item) => item.asset === "lab.example.test");
    expect(main.every((item) => item.location === "https://lab.example.test/")).toBe(true);
    expect(main.filter((item) => item.ruleId === "missing-content-security-policy")).toHaveLength(1);
    expect(main.filter((item) => item.ruleId === "cookie-missing-secure")).toHaveLength(1);
    expect(main.find((item) => item.ruleId === "cookie-missing-secure").evidence).toContain("2 Set-Cookie");
    expect(main.filter((item) => item.ruleId === "version-disclosure")).toHaveLength(1);
    expect(main.filter((item) => item.ruleId === "missing-strict-transport-security")).toHaveLength(1);
    expect(findings.some((item) => item.asset === "other.lab.example.test")).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("SYNTHETIC_SECRET_ONE");
    expect(JSON.stringify(findings)).not.toContain("SYNTHETIC_SECRET_TWO");
  });

  it("counts cookie attribute gaps without retaining cookie names or values", () => {
    const findings = httpFindings({
      url: "https://lab.example.test/login",
      protocol: "https:",
      headers: {
        "strict-transport-security": "max-age=31536000",
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        "set-cookie": ["session=SYNTHETIC_COOKIE_SECRET; Path=/", "theme=dark; Secure; HttpOnly; SameSite=Lax"],
      },
    });
    const rules = findings.map((item) => item.ruleId);
    expect(rules).toEqual([
      "cookie-missing-secure",
      "cookie-missing-httponly",
      "cookie-missing-samesite",
    ]);
    const serialized = JSON.stringify(findings);
    expect(serialized).not.toContain("SYNTHETIC_COOKIE_SECRET");
    expect(serialized).not.toContain("session=");
    expect(serialized).not.toContain("theme=");
    expect(serialized).toContain("1 Set-Cookie");
  });

  it("detects version disclosure in Server/X-Powered-By with only an allowlisted token", () => {
    expect(extractVersionToken("TestServer/1.2.3 TOP_SECRET_TOKEN")).toBe("TestServer/1.2.3");
    expect(extractVersionToken("Apache/2.4.41 (Ubuntu) SECRET")).toBe("Apache/2.4.41");
    expect(extractVersionToken(" \t nginx/1.25.3 ")).toBe("nginx/1.25.3");
    expect(extractVersionToken("TOP_SECRET nginx/1.25.3")).toBeNull();
    expect(extractVersionToken("cloudflare")).toBeNull();
    expect(extractVersionToken("Express")).toBeNull();

    const findings = httpFindings({
      url: "http://lab.example.test/",
      headers: {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "referrer-policy": "no-referrer",
        server: "TestServer/1.2.3 SYNTHETIC_SERVER_SECRET\nMORE_SECRET",
        "x-powered-by": "MockLang/4.5.6 SYNTHETIC_POWERED_SECRET",
      },
    });
    const version = findings.find((item) => item.ruleId === "version-disclosure");
    expect(version.severity).toBe("low");
    expect(version.evidence).toContain("TestServer/1.2.3");
    expect(version.evidence).toContain("MockLang/4.5.6");
    expect(version.evidence).not.toContain("SYNTHETIC_SERVER_SECRET");
    expect(version.evidence).not.toContain("SYNTHETIC_POWERED_SECRET");
    expect(version.evidence).not.toContain("MORE_SECRET");
    expect(version.evidence).not.toContain("\n");
    const clean = httpFindings({
      url: "http://lab.example.test/",
      headers: {
        "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff",
        "x-frame-options": "DENY",
        "referrer-policy": "no-referrer",
        server: "cloudflare",
      },
    });
    expect(clean.some((item) => item.ruleId === "version-disclosure")).toBe(false);
  });
});

describe("blue team TLS checks (synthetic metadata)", () => {
  it("reports invalid certificate, near expiry and hostname mismatch", () => {
    const findings = tlsFindings({
      host: "lab.example.test",
      port: 443,
      now: Date.parse("2026-12-15T00:00:00.000Z"),
      tls: {
        connected: true,
        authorized: false,
        authorizationError: "SELF_SIGNED_CERT_IN_CHAIN",
        hostnameMismatch: true,
        identityError: "Hostname/IP does not match certificate's altnames",
        validTo: "2026-12-20T00:00:00.000Z",
        daysRemaining: 5,
      },
    });
    const rules = findings.map((item) => item.ruleId);
    expect(rules).toEqual([
      "tls-invalid-certificate",
      "tls-certificate-expiring",
      "tls-hostname-mismatch",
    ]);
    expect(findings.map((item) => item.severity)).toEqual(["high", "medium", "high"]);
    expect(findings.every((item) => item.location === "https://lab.example.test/")).toBe(true);
    expect(findings.every((item) => item.asset === "lab.example.test")).toBe(true);
    expect(JSON.stringify(findings)).not.toContain("BEGIN CERTIFICATE");
    expect(findings[1].evidence).toContain("2026-12-20");
    expect(findings[0].remediation).toContain("trusted CA");
    expect(findings[0].verification).toContain("openssl");
  });

  it("reports no TLS finding for a valid long-lived certificate", () => {
    const findings = tlsFindings({
      host: "lab.example.test",
      now: Date.parse("2026-12-15T00:00:00.000Z"),
      tls: {
        connected: true,
        authorized: true,
        authorizationError: null,
        hostnameMismatch: false,
        identityError: null,
        validTo: "2027-12-15T00:00:00.000Z",
        daysRemaining: 365,
      },
    });
    expect(findings).toEqual([]);
  });

  it("splits expired certificates (high) from expiring-soon certificates (medium)", () => {
    const expired = tlsFindings({
      host: "lab.example.test",
      now: Date.parse("2026-12-15T00:00:00.000Z"),
      tls: {
        connected: true,
        authorized: true,
        validTo: "2026-12-10T00:00:00.000Z",
        daysRemaining: -5,
      },
    });
    expect(expired).toHaveLength(1);
    expect(expired[0]).toMatchObject({
      ruleId: "tls-certificate-expired",
      severity: "high",
      location: "https://lab.example.test/",
    });
    expect(expired[0].evidence).toContain("expired 5 day(s) ago");

    const expiring = tlsFindings({
      host: "lab.example.test",
      now: Date.parse("2026-12-15T00:00:00.000Z"),
      tls: {
        connected: true,
        authorized: true,
        validTo: "2026-12-25T00:00:00.000Z",
        daysRemaining: 10,
      },
    });
    expect(expiring).toHaveLength(1);
    expect(expiring[0]).toMatchObject({
      ruleId: "tls-certificate-expiring",
      severity: "medium",
    });
  });

  it("avoids duplicate invalid-certificate finding for identity-only failures and includes non-default TLS ports", () => {
    const identityOnly = tlsFindings({
      host: "lab.example.test",
      port: 8443,
      tls: {
        connected: true,
        authorized: false,
        authorizationError: "ERR_TLS_CERT_ALTNAME_INVALID",
        hostnameMismatch: true,
        identityError: "Hostname/IP does not match certificate's altnames",
        validTo: "2027-12-15T00:00:00.000Z",
        daysRemaining: 365,
      },
    });
    expect(identityOnly.map((item) => item.ruleId)).toEqual(["tls-hostname-mismatch"]);
    expect(identityOnly[0].severity).toBe("high");
    expect(identityOnly[0].location).toBe("https://lab.example.test:8443/");

    const chainAndIdentity = tlsFindings({
      host: "lab.example.test",
      tls: {
        connected: true,
        authorized: false,
        authorizationError: "SELF_SIGNED_CERT_IN_CHAIN",
        hostnameMismatch: true,
        identityError: "Hostname mismatch",
        validTo: "2027-12-15T00:00:00.000Z",
        daysRemaining: 365,
      },
    });
    expect(chainAndIdentity.map((item) => item.ruleId)).toEqual([
      "tls-invalid-certificate",
      "tls-hostname-mismatch",
    ]);
  });
});

describe("blue team transport, exposure and service checks", () => {
  it("reports HTTP without HTTPS redirect only when HTTPS works and HTTP did not upgrade", () => {
    const finding = httpUpgradeFindings({
      host: "lab.example.test",
      httpResponded: true,
      httpFinalProtocol: "http:",
      httpsResponded: true,
    });
    expect(finding).toHaveLength(1);
    expect(finding[0]).toMatchObject({
      ruleId: "http-without-https-redirect",
      severity: "medium",
      location: "https://lab.example.test/",
    });
    expect(
      httpUpgradeFindings({
        host: "lab.example.test",
        httpResponded: true,
        httpFinalProtocol: "https:",
        httpsResponded: true,
      }),
    ).toEqual([]);
    expect(
      httpUpgradeFindings({
        host: "lab.example.test",
        httpResponded: true,
        httpFinalProtocol: "http:",
        httpsResponded: false,
      }),
    ).toEqual([]);
  });

  it("detects sensitive path signatures in memory and retains no body", () => {
    const cases = [
      ["/.git/HEAD", "ref: refs/heads/main\n", true],
      ["/.git/HEAD", "<html><body>not found</body></html>", false],
      ["/.env", "APP_KEY=SYNTHETIC_ENV_SECRET\nDB_PASSWORD=more\n", true],
      ["/.env", "<html><body>SECRET=1</body></html>", false],
      ["/.env", "no assignments here", false],
      ["/server-status", "Apache Server Status for lab.example.test\nTotal accesses: 4", true],
      ["/phpinfo.php", "<title>phpinfo()</title>PHP Version => 8.2", true],
      ["/actuator/env", '{"activeProfiles":[],"propertySources":[{"name":"systemEnvironment"}]}', true],
      ["/actuator/env", '{"status":"UP"}', false],
    ];
    for (const [path, body, expected] of cases) {
      expect(detectSensitivePath(path, { status: 200, body }), path).toBe(expected);
    }
    expect(detectSensitivePath("/.env", { status: 403, body: "APP_KEY=x" })).toBe(false);
    expect(SENSITIVE_PATHS.map((entry) => entry.path)).toEqual([
      "/.git/HEAD",
      "/.env",
      "/server-status",
      "/phpinfo.php",
      "/actuator/env",
    ]);
    const finding = sensitivePathFinding("/.env", {
      origin: "http://lab.example.test:8080",
      status: 200,
    });
    expect(finding).toMatchObject({
      ruleId: "exposed-env-file",
      severity: "critical",
      cwe: "CWE-200",
      location: "http://lab.example.test:8080/.env",
    });
    expect(JSON.stringify(finding)).not.toContain("SYNTHETIC_ENV_SECRET");
    expect(finding.evidence).toContain("body not retained");
    expect(finding.remediation).toContain("rotate");
    expect(finding.verification).toContain("/.env");
  });

  it("maps risky ports to findings and leaves asset-only ports quiet", () => {
    const expected = {
      21: "medium",
      22: "low",
      23: "high",
      25: "low",
      110: "medium",
      143: "medium",
      445: "high",
      1433: "high",
      1521: "high",
      2049: "high",
      3306: "high",
      3389: "high",
      5432: "high",
      6379: "high",
      8080: "low",
      8443: "low",
      9200: "high",
      27017: "high",
    };
    for (const [port, severity] of Object.entries(expected)) {
      const findings = portFindings({ host: "lab.example.test", port: Number(port) });
      expect(findings, port).toHaveLength(1);
      expect(findings[0]).toMatchObject({
        ruleId: `exposed-service-${port}`,
        severity,
        location: "https://lab.example.test/",
      });
      expect(IDENTIFIER_RE.test(findings[0].ruleId)).toBe(true);
      expect(findings[0].remediation.length).toBeGreaterThan(20);
      expect(findings[0].verification.length).toBeGreaterThan(20);
    }
    for (const port of [80, 443, 53, 587, 993, 995]) {
      expect(portFindings({ host: "lab.example.test", port })).toEqual([]);
    }
    expect(serviceForPort(3306)).toBe("mysql");
    expect(serviceForPort(34567)).toBe("unknown");
  });
});

describe("blue team finding finalization", () => {
  it("dedupes deterministically and caps at 200 with truncation flag", () => {
    const base = {
      severity: "low",
      category: "test",
      title: "Test finding",
      asset: "lab.example.test",
      location: "https://lab.example.test/",
      evidence: "evidence",
      impact: "impact",
      remediation: "remediation",
      verification: "verification",
      cwe: "CWE-200",
    };
    const duplicates = [
      { ...base, ruleId: "rule-b", evidence: "second" },
      { ...base, ruleId: "rule-a", evidence: "first" },
      { ...base, ruleId: "rule-a", evidence: "duplicate" },
      { ...base, ruleId: "rule-high", severity: "high", evidence: "urgent" },
    ];
    const result = finalizeFindings(duplicates);
    expect(result.findings.map((finding) => finding.ruleId)).toEqual(["rule-high", "rule-a", "rule-b"]);
    expect(result.findings[1].evidence).toBe("duplicate");
    expect(result.findings.map((finding) => finding.id)).toEqual(["BT-001", "BT-002", "BT-003"]);
    expect(result.truncated).toBe(false);

    const many = Array.from({ length: 205 }, (_, index) => ({
      ...base,
      ruleId: `rule-${String(index).padStart(3, "0")}`,
      location: `https://lab.example.test/${index}`,
    }));
    const capped = finalizeFindings([...many].reverse());
    expect(capped.findings).toHaveLength(200);
    expect(capped.truncated).toBe(true);
    expect(capped.totalBeforeCap).toBe(205);
    expect(capped.findings[0].ruleId).toBe("rule-000");
    expect(capped.findings.at(-1).id).toBe("BT-200");
  });
});
