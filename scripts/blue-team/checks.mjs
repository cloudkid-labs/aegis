import { normalizeHost, safeText, sanitizeUrl } from "./scope.mjs";

export const SEVERITY_ORDER = Object.freeze(["critical", "high", "medium", "low", "info"]);
export const MAX_FINDINGS = 200;

const SEVERITY_RANK = Object.freeze({
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
});

function makeFinding({
  ruleId,
  severity,
  category,
  title,
  asset,
  location,
  evidence,
  impact,
  remediation,
  verification,
  cwe,
}) {
  const safeLocation = sanitizeUrl(location) || location;
  return {
    ruleId,
    severity,
    category,
    title: safeText(title, 200),
    asset: safeText(asset, 253).toLowerCase(),
    location: safeText(safeLocation, 512),
    evidence: safeText(evidence, 400),
    impact: safeText(impact, 400),
    remediation: safeText(remediation, 800),
    verification: safeText(verification, 400),
    cwe: safeText(cwe, 32),
  };
}

export function compareFindings(a, b) {
  const rank =
    (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
  if (rank !== 0) return rank;
  for (const key of ["ruleId", "location", "asset", "evidence"]) {
    const left = String(a[key] ?? "");
    const right = String(b[key] ?? "");
    if (left < right) return -1;
    if (left > right) return 1;
  }
  return 0;
}

export function finalizeFindings(input, cap = MAX_FINDINGS) {
  const sorted = [...input].sort(compareFindings);
  const unique = new Map();
  for (const finding of sorted) {
    const key = `${finding.ruleId}|${finding.location}`;
    if (!unique.has(key)) unique.set(key, finding);
  }
  const total = unique.size;
  const limited = [...unique.values()].slice(0, cap);
  const findings = limited.map((finding, index) => ({
    id: `BT-${String(index + 1).padStart(3, "0")}`,
    ...finding,
  }));
  return { findings, truncated: total > cap, totalBeforeCap: total };
}

function headerMap(headers) {
  const out = {};
  if (!headers || typeof headers !== "object") return out;
  for (const [key, value] of Object.entries(headers)) {
    out[String(key).toLowerCase()] = value;
  }
  return out;
}

function headerText(value) {
  if (value === undefined || value === null) return "";
  if (Array.isArray(value)) return value.map(String).join(", ");
  return String(value);
}

function hasHeader(headers, name) {
  return typeof headers[name] === "string"
    ? headers[name].trim().length > 0
    : Array.isArray(headers[name])
      ? headers[name].some((part) => String(part).trim().length > 0)
      : false;
}

const HEADER_RULES = [
  {
    header: "strict-transport-security",
    display: "Strict-Transport-Security",
    ruleId: "missing-strict-transport-security",
    severity: "medium",
    onlyHttps: true,
    cwe: "CWE-319",
    title: "Missing Strict-Transport-Security header",
    impact:
      "Without HSTS, browsers may keep using plain HTTP after the first visit, enabling cookie theft or downgrade attacks on hostile networks.",
    remediation:
      "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response (add preload only after confirming every subdomain is HTTPS). Redirect all HTTP traffic to HTTPS.",
    verification:
      "Request the HTTPS page and confirm the response includes a Strict-Transport-Security header with max-age of at least 31536000.",
  },
  {
    header: "content-security-policy",
    display: "Content-Security-Policy",
    ruleId: "missing-content-security-policy",
    severity: "medium",
    cwe: "CWE-693",
    title: "Missing Content-Security-Policy header",
    impact:
      "Without a Content-Security-Policy, injected scripts or framing are more likely to execute or render, increasing XSS and clickjacking impact.",
    remediation:
      "Define a restrictive Content-Security-Policy for HTML responses (default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none' or the required origins), then tune only required sources.",
    verification:
      "Request the page and confirm Content-Security-Policy is present, contains default-src, and blocks unwanted inline/third-party script sources.",
  },
  {
    header: "x-content-type-options",
    display: "X-Content-Type-Options",
    ruleId: "missing-x-content-type-options",
    severity: "low",
    cwe: "CWE-693",
    title: "Missing X-Content-Type-Options header",
    impact:
      "Browsers may MIME-sniff responses, allowing some uploaded or user-controlled files to be interpreted as executable content.",
    remediation:
      "Add X-Content-Type-Options: nosniff to all responses at the application or reverse proxy, and send accurate Content-Type headers.",
    verification:
      "Request the page and confirm the response includes X-Content-Type-Options: nosniff.",
  },
  {
    header: "x-frame-options",
    display: "X-Frame-Options or Content-Security-Policy frame-ancestors",
    ruleId: "missing-frame-options",
    severity: "medium",
    cwe: "CWE-1021",
    title: "Missing frame protection (X-Frame-Options or CSP frame-ancestors)",
    impact:
      "The page can be embedded in a hostile frame, enabling clickjacking of authenticated actions.",
    remediation:
      "Send X-Frame-Options: DENY (or SAMEORIGIN) and/or Content-Security-Policy: frame-ancestors 'none' (or the allowed origins) on HTML responses.",
    verification:
      "Request the page and confirm X-Frame-Options is present or Content-Security-Policy contains a frame-ancestors directive.",
  },
  {
    header: "referrer-policy",
    display: "Referrer-Policy",
    ruleId: "missing-referrer-policy",
    severity: "low",
    cwe: "CWE-200",
    title: "Missing Referrer-Policy header",
    impact:
      "URLs (including sensitive path or query data) may leak to third-party sites through the Referer header.",
    remediation:
      "Send Referrer-Policy: strict-origin-when-cross-origin (or no-referrer where appropriate) on all responses.",
    verification:
      "Request the page and confirm the response includes a Referrer-Policy header with a restrictive value.",
  },
];

const COOKIE_RULES = {
  secure: {
    ruleId: "cookie-missing-secure",
    severity: "medium",
    cwe: "CWE-614",
    title: "Cookie missing Secure attribute",
    impact:
      "Cookies without Secure can be transmitted over plain HTTP and intercepted by a network attacker.",
    remediation:
      "Add the Secure attribute to every session and authentication cookie (for example a cookie with Secure; HttpOnly; SameSite=Lax attributes) and serve the site over HTTPS only.",
    verification:
      "Check each Set-Cookie response header for session cookies and confirm every one includes the Secure attribute.",
  },
  httpOnly: {
    ruleId: "cookie-missing-httponly",
    severity: "medium",
    cwe: "CWE-1004",
    title: "Cookie missing HttpOnly attribute",
    impact:
      "Client-side scripts can read non-HttpOnly cookies, so any XSS can steal session tokens.",
    remediation:
      "Add the HttpOnly attribute to session and authentication cookies at the application or reverse proxy.",
    verification:
      "Check each Set-Cookie response header for session cookies and confirm every one includes the HttpOnly attribute.",
  },
  sameSite: {
    ruleId: "cookie-missing-samesite",
    severity: "low",
    cwe: "CWE-1275",
    title: "Cookie missing SameSite attribute",
    impact:
      "Cookies without SameSite may be sent on cross-site requests, weakening CSRF defenses.",
    remediation:
      "Add SameSite=Lax (or SameSite=Strict for sensitive cookies) to session cookies, using SameSite=None; Secure only where cross-site use is required.",
    verification:
      "Check each Set-Cookie response header and confirm it includes a SameSite attribute with the intended policy.",
  },
};

function countCookieGaps(headers) {
  const raw = headers["set-cookie"];
  const cookies = Array.isArray(raw) ? raw : typeof raw === "string" ? [raw] : [];
  const gaps = { secure: 0, httpOnly: 0, sameSite: 0 };
  for (const cookie of cookies) {
    const parts = String(cookie).split(";").slice(1).map((part) => part.trim().toLowerCase());
    const attributes = parts.filter(Boolean);
    if (!attributes.includes("secure")) gaps.secure++;
    if (!attributes.includes("httponly")) gaps.httpOnly++;
    if (!attributes.some((attribute) => attribute.startsWith("samesite="))) gaps.sameSite++;
  }
  return gaps;
}

// Strictly anchored allowlisted product/version token: anything after it is discarded.
const VERSION_TOKEN_RE = /^[A-Za-z][A-Za-z0-9._-]{0,31}(?:\/[0-9][A-Za-z0-9._-]{0,31})?/;
const VERSION_LOOKING_RE = /(?:\d+\.\d+)|(?:[A-Za-z][A-Za-z0-9._-]*\/\d+)/;

export function extractVersionToken(value) {
  const trimmed = String(value ?? "").trim();
  const match = VERSION_TOKEN_RE.exec(trimmed);
  if (!match) return null;
  const token = match[0];
  if (!VERSION_LOOKING_RE.test(token)) return null;
  return safeText(token, 64);
}

function httpOriginInfo(url, protocol) {
  const location = sanitizeUrl(url);
  if (!location) return null;
  let parsed;
  try {
    parsed = new URL(location);
  } catch {
    return null;
  }
  const asset = normalizeHost(parsed.hostname);
  const originRoot = `${parsed.protocol}//${parsed.hostname}${parsed.port ? `:${parsed.port}` : ""}/`;
  return {
    asset,
    location: originRoot,
    origin: parsed.origin,
    protocol: protocol || parsed.protocol,
  };
}

// Aggregates header/cookie/version findings per origin so multiple pages do not
// multiply findings or dilute the 200-finding cap.
export function createHttpFindingCollector() {
  const origins = new Map();
  const stateFor = (info) => {
    if (!origins.has(info.origin)) {
      origins.set(info.origin, {
        asset: info.asset,
        location: info.location,
        protocol: info.protocol,
        missingHeaders: new Set(),
        cookies: { secure: 0, httpOnly: 0, sameSite: 0 },
        versionTokens: { Server: new Set(), "X-Powered-By": new Set() },
      });
    }
    return origins.get(info.origin);
  };

  return {
    add({ url, headers = {}, protocol = null, status = 200 } = {}) {
      const info = httpOriginInfo(url, protocol);
      if (!info) return;
      const state = stateFor(info);
      if (String(info.protocol).startsWith("https:")) state.protocol = "https:";
      const map = headerMap(headers);
      const contentType = headerText(map["content-type"]).toLowerCase();
      const looksHtml =
        !contentType ||
        contentType.includes("text/html") ||
        contentType.includes("application/xhtml");
      const statusNumber = Number.isFinite(status) ? Number(status) : 200;
      const html2xx = statusNumber >= 200 && statusNumber < 300 && looksHtml;
      for (const rule of HEADER_RULES) {
        if (rule.onlyHttps && state.protocol !== "https:") continue;
        if (
          (rule.ruleId === "missing-content-security-policy" ||
            rule.ruleId === "missing-frame-options") &&
          !html2xx
        ) {
          continue;
        }
        if (rule.ruleId === "missing-frame-options") {
          const csp = headerText(map["content-security-policy"]);
          const hasFrameAncestors = /\bframe-ancestors\b/i.test(csp);
          if (hasHeader(map, "x-frame-options") || hasFrameAncestors) continue;
        } else if (hasHeader(map, rule.header)) {
          continue;
        }
        state.missingHeaders.add(rule.ruleId);
      }
      const gaps = countCookieGaps(map);
      state.cookies.secure += gaps.secure;
      state.cookies.httpOnly += gaps.httpOnly;
      state.cookies.sameSite += gaps.sameSite;
      for (const name of ["Server", "X-Powered-By"]) {
        const token = extractVersionToken(
          headerText(map[name === "Server" ? "server" : "x-powered-by"]),
        );
        if (token) state.versionTokens[name].add(token);
      }
    },
    findings() {
      const out = [];
      for (const origin of [...origins.keys()].sort()) {
        const state = origins.get(origin);
        for (const rule of HEADER_RULES) {
          if (!state.missingHeaders.has(rule.ruleId)) continue;
          out.push(
            makeFinding({
              ruleId: rule.ruleId,
              severity: rule.severity,
              category: "headers",
              title: rule.title,
              asset: state.asset,
              location: state.location,
              evidence: `Missing response header: ${rule.display}`,
              impact: rule.impact,
              remediation: rule.remediation,
              verification: rule.verification,
              cwe: rule.cwe,
            }),
          );
        }
        const addCookie = (count, key) => {
          if (count <= 0) return;
          const rule = COOKIE_RULES[key];
          out.push(
            makeFinding({
              ruleId: rule.ruleId,
              severity: rule.severity,
              category: "cookies",
              title: rule.title,
              asset: state.asset,
              location: state.location,
              evidence: `${count} Set-Cookie header(s) missing the ${key === "secure" ? "Secure" : key === "httpOnly" ? "HttpOnly" : "SameSite"} attribute; cookie names and values are not retained.`,
              impact: rule.impact,
              remediation: rule.remediation,
              verification: rule.verification,
              cwe: rule.cwe,
            }),
          );
        };
        addCookie(state.cookies.secure, "secure");
        addCookie(state.cookies.httpOnly, "httpOnly");
        addCookie(state.cookies.sameSite, "sameSite");
        const disclosed = [];
        for (const name of ["Server", "X-Powered-By"]) {
          const tokens = [...state.versionTokens[name]].sort();
          if (tokens.length) disclosed.push(`${name}=${tokens.join(",")}`);
        }
        if (disclosed.length) {
          out.push(
            makeFinding({
              ruleId: "version-disclosure",
              severity: "low",
              category: "version-disclosure",
              title: "Server or framework version disclosed in response header",
              asset: state.asset,
              location: state.location,
              evidence: `Version-like response header value: ${disclosed.join("; ")}`,
              impact:
                "Exact product versions help attackers match known vulnerabilities to the exposed software.",
              remediation:
                "Remove version tokens from response headers: set server_tokens off (nginx) or ServerTokens Prod (Apache), set expose_php=Off, disable X-Powered-By (for example app.disable('x-powered-by') in Express), and strip X-Powered-By at the reverse proxy.",
              verification:
                "Request the page and confirm Server and X-Powered-By headers no longer contain product version digits.",
              cwe: "CWE-200",
            }),
          );
        }
      }
      return out;
    },
  };
}

export function httpFindings({ url, headers = {}, protocol = null, status = 200 } = {}) {
  const collector = createHttpFindingCollector();
  collector.add({ url, headers, protocol, status });
  return collector.findings();
}

export function tlsFindings({ host, port = 443, tls = {}, now = Date.now() } = {}) {
  const asset = normalizeHost(host);
  const portNumber = Number.isInteger(Number(port)) && Number(port) > 0 && Number(port) <= 65535
    ? Number(port)
    : 443;
  const location = `https://${asset}${portNumber === 443 ? "" : `:${portNumber}`}/`;
  const out = [];
  const connected = tls.connected !== false;
  const authError = typeof tls.authorizationError === "string" ? tls.authorizationError : "";
  const hasAuthFailure =
    tls.authorized === false || (tls.authorized !== true && authError.length > 0);
  const identityFailure = tls.hostnameMismatch === true || Boolean(tls.identityError);
  const authErrorIsIdentity =
    !authError || /altname|hostname|ip address mismatch|does not match|identity/i.test(authError);
  const chainFailure =
    connected && hasAuthFailure && !(identityFailure && authErrorIsIdentity);
  if (chainFailure) {
    const reason = safeText(authError || "certificate not trusted", 140);
    out.push(
      makeFinding({
        ruleId: "tls-invalid-certificate",
        severity: "high",
        category: "tls",
        title: "TLS certificate is invalid or not trusted",
        asset,
        location,
        evidence: `TLS authorization failed on port ${portNumber}: ${reason}`,
        impact:
          "Clients cannot authenticate the server; users face interception or certificate warnings and may be trained to bypass them.",
        remediation:
          "Deploy a certificate issued by a trusted CA that includes the full intermediate chain, remove expired or self-signed certificates from public endpoints, and enable automatic renewal and reload.",
        verification:
          "Run openssl s_client -connect <host>:<port> -servername <host> -verify_return_error and confirm Verify return code is 0 (ok).",
        cwe: "CWE-295",
      }),
    );
  }
  let validTo = null;
  let daysRemaining = null;
  if (typeof tls.validTo === "string" && Number.isFinite(Date.parse(tls.validTo))) {
    validTo = new Date(Date.parse(tls.validTo)).toISOString();
    daysRemaining = Number.isFinite(tls.daysRemaining)
      ? Math.floor(tls.daysRemaining)
      : Math.floor((Date.parse(validTo) - now) / 86400000);
  }
  if (connected && validTo && daysRemaining !== null) {
    const date = validTo.slice(0, 10);
    if (daysRemaining < 0) {
      out.push(
        makeFinding({
          ruleId: "tls-certificate-expired",
          severity: "high",
          category: "tls",
          title: "TLS certificate has expired",
          asset,
          location,
          evidence: `TLS certificate expired ${Math.abs(daysRemaining)} day(s) ago (valid to ${date}); body and raw certificate not retained.`,
          impact:
            "Clients reject the expired certificate, interrupting service availability and exposing users to bypass warnings.",
          remediation:
            "Renew and deploy the certificate immediately (automate ACME or the CA renewal process), install the full chain, reload the web server, and add expiry monitoring with advance alerts.",
          verification:
            "Check the live certificate validity dates and confirm expiry is in the future, openssl verification succeeds, and the service reloads cleanly.",
          cwe: "CWE-298",
        }),
      );
    } else if (daysRemaining <= 30) {
      out.push(
        makeFinding({
          ruleId: "tls-certificate-expiring",
          severity: "medium",
          category: "tls",
          title: "TLS certificate expires within 30 days",
          asset,
          location,
          evidence: `TLS certificate expires in ${daysRemaining} day(s) (valid to ${date}); raw certificate not retained.`,
          impact:
            "An expiring certificate will cause browser and client errors and interrupt service availability if not renewed.",
          remediation:
            "Renew the certificate before expiry (automate ACME or the CA renewal process), deploy the new certificate and chain, and reload the web server; alert at least 14 days before expiry.",
          verification:
            "Check the live certificate validity dates and confirm expiry is more than 30 days away and the service reloads cleanly.",
          cwe: "CWE-298",
        }),
      );
    }
  }
  if (connected && identityFailure) {
    out.push(
      makeFinding({
        ruleId: "tls-hostname-mismatch",
        severity: "high",
        category: "tls",
        title: "TLS certificate hostname mismatch",
        asset,
        location,
        evidence: `TLS certificate identity check failed: ${safeText(tls.identityError || "hostname does not match certificate", 140)}`,
        impact:
          "Clients cannot reliably bind the certificate to the requested hostname, enabling impersonation or man-in-the-middle attacks.",
        remediation:
          "Issue a certificate whose Subject Alternative Names include the exact hostname (and intended aliases), deploy it on the endpoint, and remove mismatched certificates.",
        verification:
          "Run openssl s_client -connect <host>:<port> -servername <host> and confirm the presented certificate SAN matches the hostname with Verify return code 0 (ok).",
        cwe: "CWE-297",
      }),
    );
  }
  return out;
}

export function httpUpgradeFindings({
  host,
  port = 80,
  httpResponded = false,
  httpFinalProtocol = null,
  httpsResponded = false,
} = {}) {
  if (!httpResponded || !httpsResponded) return [];
  if (httpFinalProtocol === "https:") return [];
  if (httpFinalProtocol !== "http:") return [];
  const asset = normalizeHost(host);
  const location = `https://${asset}/`;
  return [
    makeFinding({
      ruleId: "http-without-https-redirect",
      severity: "medium",
      category: "transport",
      title: "HTTP served without redirect to HTTPS",
      asset,
      location,
      evidence: `HTTP port ${port} responded without redirecting to HTTPS while HTTPS is reachable on ${asset}.`,
      impact:
        "Users and clients can use an unencrypted channel, exposing cookies, credentials and content to interception or tampering.",
      remediation:
        "Redirect all HTTP requests to HTTPS with a 301 or 308 response at the edge/server, enable HSTS on HTTPS responses, and disable plaintext content on port 80 (and 8080).",
      verification:
        "Request http://<host>/ and confirm the response is 301 or 308 with a Location header using https://, and HTTPS serves the page successfully.",
      cwe: "CWE-319",
    }),
  ];
}

function bodyText(body) {
  if (Buffer.isBuffer(body)) return body.toString("utf8");
  return typeof body === "string" ? body : "";
}

const GIT_HEAD_RE = /(?:^|\n)ref:\s+refs\/[A-Za-z0-9._\/-]+|(?:^|\n)[0-9a-f]{40}\s*(?:\n|$)/i;
const ENV_RE = /(?:^|\n)[A-Z][A-Z0-9_]{1,63}\s*=\s*[^\s#][^\n]*/;
const HTML_RE = /<html[\s>]|<!doctype\s+html|<body[\s>]/i;

export const SENSITIVE_PATHS = Object.freeze([
  {
    path: "/.git/HEAD",
    ruleId: "exposed-git-metadata",
    severity: "high",
    cwe: "CWE-527",
    title: "Exposed Git metadata (.git/HEAD)",
    detect(text) {
      if (HTML_RE.test(text)) return false;
      return GIT_HEAD_RE.test(text);
    },
    impact:
      "Exposed repository metadata can disclose source paths and commit history and may allow reconstruction of the full repository and its secrets.",
    remediation:
      "Remove .git directories from the web root or deploy only exported build artifacts; deny /.git at the reverse proxy (return 404); review repository history for secrets and rotate exposed credentials.",
    verification:
      "Request /.git/HEAD and confirm it returns 403 or 404 and no Git ref or commit hash appears.",
  },
  {
    path: "/.env",
    ruleId: "exposed-env-file",
    severity: "critical",
    cwe: "CWE-200",
    title: "Exposed .env configuration file",
    detect(text) {
      if (HTML_RE.test(text)) return false;
      return ENV_RE.test(text);
    },
    impact:
      "Publicly readable .env files commonly contain database passwords, API keys and application secrets that allow direct compromise of the system and connected services.",
    remediation:
      "Remove .env files from the web root, load configuration from environment variables or a secrets manager, deny dotfiles at the reverse proxy (return 404), and rotate every credential that may have been exposed.",
    verification:
      "Request /.env and confirm it returns 403 or 404; confirm no KEY=VALUE configuration content is returned.",
  },
  {
    path: "/server-status",
    ruleId: "exposed-server-status",
    severity: "medium",
    cwe: "CWE-200",
    title: "Exposed Apache server-status page",
    detect(text) {
      return /Apache Server Status|Server Version:\s*Apache|Total accesses:\s*\d+/i.test(text);
    },
    impact:
      "The status page discloses internal request paths, client addresses and server version details useful for reconnaissance.",
    remediation:
      "Disable mod_status or restrict /server-status to localhost or trusted administrator addresses (for example Require local) and return 403/404 to public clients.",
    verification:
      "Request /server-status from an untrusted network and confirm it returns 403 or 404.",
  },
  {
    path: "/phpinfo.php",
    ruleId: "exposed-phpinfo",
    severity: "medium",
    cwe: "CWE-200",
    title: "Exposed phpinfo() diagnostic page",
    detect(text) {
      return /<title>\s*phpinfo\(\)|PHP Version\s*=>|phpinfo\(\)\s*<\/title>/i.test(text);
    },
    impact:
      "phpinfo output discloses PHP version, loaded modules, configuration, filesystem paths and environment details.",
    remediation:
      "Remove phpinfo.php and other diagnostic scripts from production, restrict administrative diagnostics to authenticated internal access, and set expose_php=Off.",
    verification:
      "Request /phpinfo.php and confirm it returns 403 or 404.",
  },
  {
    path: "/actuator/env",
    ruleId: "exposed-actuator-env",
    severity: "high",
    cwe: "CWE-200",
    title: "Exposed Spring Boot Actuator env endpoint",
    detect(text) {
      return /"propertySources"\s*:/.test(text);
    },
    impact:
      "The Actuator env endpoint can disclose configuration properties, credentials, service URLs and environment details.",
    remediation:
      "Restrict Actuator exposure (for example management.endpoints.web.exposure.include=health,info only), remove or secure the env endpoint with authentication on a separate management port, and return 401/404 to public clients.",
    verification:
      "Request /actuator/env and confirm it returns 401, 403 or 404 and no propertySources JSON is returned.",
  },
]);

export function detectSensitivePath(path, { status = 0, body = "" } = {}) {
  if (!(status >= 200 && status < 300)) return false;
  const spec = SENSITIVE_PATHS.find((entry) => entry.path === path);
  if (!spec) return false;
  const text = bodyText(body);
  if (!text) return false;
  return spec.detect(text);
}

export function sensitivePathFinding(path, { origin, status = 200 } = {}) {
  const spec = SENSITIVE_PATHS.find((entry) => entry.path === path);
  if (!spec) return null;
  const location = sanitizeUrl(`${origin}${spec.path}`) || `${origin}${spec.path}`;
  let asset = "";
  try {
    asset = normalizeHost(new URL(location).hostname);
  } catch {
    asset = "";
  }
  return makeFinding({
    ruleId: spec.ruleId,
    severity: spec.severity,
    category: "exposure",
    title: spec.title,
    asset,
    location,
    evidence: `Path ${spec.path} returned HTTP ${status} matching the exposure signature; response body not retained.`,
    impact: spec.impact,
    remediation: spec.remediation,
    verification: spec.verification,
    cwe: spec.cwe,
  });
}

const PORT_SERVICES = Object.freeze({
  21: {
    service: "ftp",
    label: "FTP",
    severity: "medium",
    remediation:
      "Replace plaintext FTP with SFTP or FTPS, require authentication, and restrict port 21 to trusted administrator addresses through firewall or VPN rules.",
  },
  22: {
    service: "ssh",
    label: "SSH",
    severity: "low",
    remediation:
      "Restrict port 22 to trusted administrator networks or a bastion/VPN, require key-based authentication, disable password login, and monitor authentication failures.",
  },
  23: {
    service: "telnet",
    label: "Telnet",
    severity: "high",
    remediation:
      "Disable Telnet immediately and replace it with SSH; block TCP port 23 at the firewall and rotate any credentials sent over Telnet.",
  },
  25: {
    service: "smtp",
    label: "SMTP",
    severity: "low",
    remediation:
      "Restrict SMTP relay access to intended mail gateways, require STARTTLS and authentication for submission, and block open relay behavior.",
  },
  53: { service: "dns", label: "DNS" },
  80: { service: "http", label: "HTTP" },
  110: {
    service: "pop3",
    label: "POP3",
    severity: "medium",
    remediation:
      "Disable plaintext POP3 on port 110 or enforce STARTTLS, require strong authentication, and prefer POP3S on port 995 or a VPN for remote mail access.",
  },
  143: {
    service: "imap",
    label: "IMAP",
    severity: "medium",
    remediation:
      "Disable plaintext IMAP on port 143 or enforce STARTTLS, require strong authentication, and prefer IMAPS on port 993 or a VPN for remote mail access.",
  },
  443: { service: "https", label: "HTTPS" },
  445: {
    service: "smb",
    label: "SMB",
    severity: "high",
    remediation:
      "Block SMB (TCP 445) at the internet edge immediately, restrict file sharing to trusted internal networks, disable SMBv1, and require authentication and signing.",
  },
  587: { service: "submission", label: "Mail submission" },
  993: { service: "imaps", label: "IMAPS" },
  995: { service: "pop3s", label: "POP3S" },
  1433: {
    service: "mssql",
    label: "Microsoft SQL Server",
    severity: "high",
    remediation:
      "Remove public access to TCP 1433, restrict database access to application hosts through firewall/private networking, enforce TLS and strong authentication, and disable unused accounts.",
  },
  1521: {
    service: "oracle",
    label: "Oracle database listener",
    severity: "high",
    remediation:
      "Remove public access to TCP 1521, bind the listener to private interfaces, restrict access via firewall/VPN, and keep database authentication and TLS configured.",
  },
  2049: {
    service: "nfs",
    label: "NFS",
    severity: "high",
    remediation:
      "Block public access to TCP/UDP 2049, restrict NFS exports to trusted hosts with strong authentication (for example Kerberos), and use firewall rules and private networking.",
  },
  3306: {
    service: "mysql",
    label: "MySQL",
    severity: "high",
    remediation:
      "Bind MySQL to localhost or private interfaces, remove public access to TCP 3306 with firewall rules, require TLS for remote clients, and enforce least-privilege accounts.",
  },
  3389: {
    service: "rdp",
    label: "RDP",
    severity: "high",
    remediation:
      "Remove public RDP access, require a VPN or bastion with MFA for remote administration, restrict source addresses, enable Network Level Authentication and account lockout, and patch promptly.",
  },
  5432: {
    service: "postgres",
    label: "PostgreSQL",
    severity: "high",
    remediation:
      "Bind PostgreSQL to localhost or private interfaces, remove public access to TCP 5432 with firewall rules, require TLS and strong authentication (scram-sha-256), and review pg_hba.conf.",
  },
  6379: {
    service: "redis",
    label: "Redis",
    severity: "high",
    remediation:
      "Bind Redis to localhost or private interfaces, block TCP 6379 at the firewall, enable requirepass/ACL authentication and TLS, and rename or disable dangerous commands.",
  },
  8080: {
    service: "http-alt",
    label: "Alternate HTTP",
    severity: "low",
    remediation:
      "Serve only intended web content on port 8080, enforce the same authentication, headers and TLS redirect policy as port 443, or close the port if unused.",
  },
  8443: {
    service: "https-alt",
    label: "Alternate HTTPS",
    severity: "low",
    remediation:
      "Confirm port 8443 serves only intended HTTPS content with a valid certificate and consistent security policy, or close the port if unused.",
  },
  9200: {
    service: "elasticsearch",
    label: "Elasticsearch",
    severity: "high",
    remediation:
      "Do not expose Elasticsearch HTTP (TCP 9200) publicly; bind to private interfaces, enable security/authentication and TLS, and restrict access with firewall rules.",
  },
  27017: {
    service: "mongodb",
    label: "MongoDB",
    severity: "high",
    remediation:
      "Bind MongoDB to localhost or private interfaces, block TCP 27017 at the firewall, enable authentication and TLS, and restrict database users to least privilege.",
  },
});

export function serviceForPort(port) {
  return PORT_SERVICES[port]?.service || "unknown";
}

export function portInfo(port) {
  return PORT_SERVICES[port] || null;
}

export function portFindings({ host, port } = {}) {
  const entry = PORT_SERVICES[port];
  if (!entry || !entry.severity) return [];
  const asset = normalizeHost(host);
  return [
    makeFinding({
      ruleId: `exposed-service-${port}`,
      severity: entry.severity,
      category: "services",
      title: `Exposed ${entry.label} service on port ${port}`,
      asset,
      location: `https://${asset}/`,
      evidence: `TCP port ${port} (${entry.service}) accepted a connection on ${asset}.`,
      impact:
        "An attacker with network reachability can identify, authenticate to or exploit the exposed service, increasing the attack surface.",
      remediation: entry.remediation,
      verification: `From an untrusted network confirm TCP port ${port} is filtered or closed (for example nmap -Pn -p ${port} <host>) while approved administrative access still works through the intended path.`,
      cwe: "CWE-1327",
    }),
  ];
}
