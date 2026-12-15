// Offline native-report parsing. Rich detail (claims, DNS classes, HTTP
// status/tech, template ids) stays browser-local; only the existing
// aegis-observations-v1 hostname projection or a sarif-2.1.0 projection
// is returned as an envelope for POST /api/scopes/:id/imports.

export const NATIVE_PRODUCERS = [
  "subfinder",
  "dnsx",
  "httpx",
  "katana",
  "nuclei",
  "zap-baseline",
  "zap-full",
] as const;
export type NativeProducer = (typeof NATIVE_PRODUCERS)[number];

export type NativeDefect = { record: number; message: string };
export type NativeClaim = { producer: string; record: number; host: string; source?: string | null };
export type NativeHttp = {
  location: string;
  observedAt: string;
  producer: string;
  status: number | null;
  techState: "missing" | "empty" | "present";
  tech: string[];
};
export type NativeFinding = {
  producer: string;
  ruleId: string | null;
  templateId?: string;
  location: string;
  parameter: string | null;
  severity: string;
  record: number;
  uncertainRule: boolean;
  uncertainSeverity: boolean;
};
export type NativeDns = {
  ipv4Only: number;
  ipv6Only: number;
  both: number;
  noAddress: number;
  distinctHosts: number;
};
export type NativeReportResult = {
  envelope: Record<string, unknown> | null;
  defects: NativeDefect[];
  submitted: number;
  excluded: number;
  claims: NativeClaim[];
  dns: NativeDns;
  http: NativeHttp[];
  findings: NativeFinding[];
  uncertainSeverity: number;
  uncertainRule: number;
};
export type ParseNativeReportInput = {
  producer: string;
  text?: string;
  bytes?: Uint8Array | ArrayBuffer;
  input?: string | Uint8Array | ArrayBuffer;
  sourceRef: string;
  observedAt: string;
  scopeDomain: string;
};

const MAX_BYTES = 262144;
const MAX_RECORDS = 200;
const ID_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/;
const TS_RE =
  /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/;
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PARAM_RE = /^[A-Za-z][\w-]{0,63}$/;
const HOSTNAME_PRODUCERS = new Set(["subfinder", "dnsx", "httpx", "katana"]);

function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

// Mirrors src/inventory/input.ts domain() without throwing.
function validLabels(host: string): boolean {
  const labels = host.split(".");
  const tld = labels.at(-1) ?? "";
  return (
    host.length <= 253 &&
    labels.length >= 2 &&
    !/^\d+$/.test(tld) &&
    labels.every((x) => LABEL_RE.test(x))
  );
}
function normalizeHost(v: unknown): string | null {
  if (
    typeof v !== "string" ||
    v.length > 255 ||
    !/^[\p{L}\p{N}\p{M}.\-]+$/u.test(v)
  )
    return null;
  let host = "";
  try {
    host = new URL("https://" + v).hostname.replace(/\.$/, "");
  } catch {
    return null;
  }
  return validLabels(host) ? host : null;
}
function parseUrl(raw: unknown): { host: string; location: string } | null {
  if (typeof raw !== "string" || raw === "") return null;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  const host = url.hostname.toLowerCase().replace(/\.$/, "");
  if (!validLabels(host)) return null;
  const port = url.port ? ":" + url.port : "";
  return { host, location: `${url.protocol}//${host}${port}${url.pathname}` };
}
function isIpv4(v: string): boolean {
  const parts = v.split(".");
  return parts.length === 4 && parts.every((part) =>
    /^(?:0|[1-9]\d{0,2})$/.test(part) && Number(part) <= 255,
  );
}
function isIpv6(v: string): boolean {
  if (!v.includes(":") || !/^[\da-f:.]+$/i.test(v)) return false;
  const ipv4 = v.includes(".") ? v.slice(v.lastIndexOf(":") + 1) : null;
  if (ipv4 !== null && !isIpv4(ipv4)) return false;
  try {
    return new URL(`http://[${v}]`).hostname.startsWith("[");
  } catch {
    return false;
  }
}
function validStatus(v: unknown): number | null {
  return typeof v === "number" &&
    Number.isInteger(v) &&
    v >= 100 &&
    v <= 599
    ? v
    : null;
}
function identifierSafe(v: string): boolean {
  return ID_RE.test(v);
}

export function parseNativeReport(
  input: ParseNativeReportInput,
): NativeReportResult {
  const defects: NativeDefect[] = [];
  const claims: NativeClaim[] = [];
  const http: NativeHttp[] = [];
  const findings: NativeFinding[] = [];
  const findingResults: Record<string, unknown>[] = [];
  const records: { kind: string; host: string; value: string }[] = [];
  const dnsMap = new Map<string, { v4: boolean; v6: boolean }>();
  let submitted = 0,
    excluded = 0,
    uncertainSeverity = 0,
    uncertainRule = 0;
  const defect = (record: number, message: string) =>
    defects.push({ record, message });
  const finish = (
    envelope: Record<string, unknown> | null,
  ): NativeReportResult => {
    const dns: NativeDns = {
      ipv4Only: 0,
      ipv6Only: 0,
      both: 0,
      noAddress: 0,
      distinctHosts: dnsMap.size,
    };
    for (const d of dnsMap.values()) {
      if (d.v4 && d.v6) dns.both++;
      else if (d.v4) dns.ipv4Only++;
      else if (d.v6) dns.ipv6Only++;
      else dns.noAddress++;
    }
    const invalid = defects.length > 0 && defects.some((d) => d.message !== "No supported in-scope records");
    return {
      envelope: defects.length ? null : envelope,
      defects,
      submitted,
      excluded: invalid ? 0 : excluded,
      claims: invalid ? [] : claims,
      dns: invalid ? { ipv4Only: 0, ipv6Only: 0, both: 0, noAddress: 0, distinctHosts: 0 } : dns,
      http: invalid ? [] : http,
      findings: invalid ? [] : findings,
      uncertainSeverity: invalid ? 0 : uncertainSeverity,
      uncertainRule: invalid ? 0 : uncertainRule,
    };
  };

  const producer = input?.producer;
  if (
    typeof producer !== "string" ||
    !(NATIVE_PRODUCERS as readonly string[]).includes(producer)
  )
    defect(0, "Unsupported producer");
  if (typeof input?.sourceRef !== "string" || !ID_RE.test(input.sourceRef))
    defect(0, "Invalid source reference");
  if (
    typeof input?.observedAt !== "string" ||
    !TS_RE.test(input.observedAt) ||
    !Number.isFinite(Date.parse(input.observedAt))
  )
    defect(0, "Invalid observed-at timestamp");
  const scope = normalizeHost(input?.scopeDomain);
  if (!scope) defect(0, "Invalid scope domain");
  if (defects.length || !scope) return finish(null);
  const inside = (host: string) =>
    host === scope || host.endsWith("." + scope);
  const observedAt = new Date(input.observedAt).toISOString();
  const sourceRef = input.sourceRef;

  let bytes: Uint8Array | null = null;
  const rawBytes = input.bytes ?? input.input;
  if (rawBytes instanceof Uint8Array) bytes = rawBytes;
  else if (rawBytes instanceof ArrayBuffer) bytes = new Uint8Array(rawBytes);
  else if (typeof rawBytes === "string")
    bytes = new TextEncoder().encode(rawBytes);
  else if (typeof input.text === "string")
    bytes = new TextEncoder().encode(input.text);
  if (!bytes) {
    defect(0, "Missing report input");
    return finish(null);
  }
  if (bytes.byteLength > MAX_BYTES) {
    defect(0, "Report exceeds 256 KiB");
    return finish(null);
  }
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    defect(0, "Report is not valid UTF-8");
    return finish(null);
  }

  const addClaim = (record: number, host: string, source?: unknown) => {
    records.push({ kind: "hostname", host, value: host });
    if (!inside(host)) {
      excluded++;
      return false;
    }
    claims.push({
      producer, record, host,
      ...(producer === "subfinder" ? { source: typeof source === "string" && identifierSafe(source) ? source : null } : {}),
    });
    return true;
  };
  const addFinding = (finding: NativeFinding) => {
    findings.push(finding);
    findingResults.push({
      ...(finding.ruleId ? { ruleId: finding.ruleId } : {}),
      level: finding.severity,
      message: { text: "Imported observation; not independently verified." },
      locations: [{
        physicalLocation: { artifactLocation: {
          uri: finding.location + (finding.parameter ? "?" + finding.parameter : ""),
        } },
      }],
    });
  };
  const excludeFinding = () => {
    excluded++;
    findingResults.push({
      message: { text: "Imported observation; not independently verified." },
    });
  };

  function process(rec: Record<string, unknown>, record: number) {
    if (producer === "subfinder") {
      const host = normalizeHost(rec.host);
      if (!host) return defect(record, "Invalid host");
      addClaim(record, host, rec.source);
      return;
    }
    if (producer === "dnsx") {
      const host = normalizeHost(rec.host);
      if (!host) return defect(record, "Invalid host");
      let bad = false;
      for (const key of ["a", "aaaa", "cname"] as const) {
        const v = rec[key];
        if (
          v !== undefined &&
          !(Array.isArray(v) && v.every((x) =>
            typeof x === "string" && (key === "a" ? isIpv4(x) : key === "aaaa" ? isIpv6(x) : true),
          ))
        )
          bad = true;
      }
      if (bad) return defect(record, "Invalid address fields");
      if (!addClaim(record, host)) return;
      const d = dnsMap.get(host) ?? { v4: false, v6: false };
      if (Array.isArray(rec.a) && rec.a.length) d.v4 = true;
      if (Array.isArray(rec.aaaa) && rec.aaaa.length) d.v6 = true;
      dnsMap.set(host, d);
      return;
    }
    if (producer === "httpx") {
      let raw: unknown;
      if (rec.url !== undefined && rec.url !== null) raw = rec.url;
      else if (rec.host !== undefined && rec.host !== null) {
        const host = normalizeHost(rec.host);
        raw = host ? `https://${host}` : null;
      }
      if (raw === undefined) return defect(record, "Missing URL");
      const parsed = parseUrl(raw);
      if (!parsed) return defect(record, "Invalid URL");
      let status: number | null = null,
        bad = false;
      if (rec.status_code !== undefined) {
        status = validStatus(rec.status_code);
        if (status === null) {
          defect(record, "Invalid status code");
          bad = true;
        }
      }
      let techState: NativeHttp["techState"] = "missing",
        tech: string[] = [];
      if (rec.tech !== undefined) {
        if (
          !Array.isArray(rec.tech) ||
          rec.tech.length > 32 ||
          !rec.tech.every(
            (x) => typeof x === "string" && x.length <= 64,
          )
        ) {
          defect(record, "Invalid tech field");
          bad = true;
        } else {
          tech = [...rec.tech] as string[];
          techState = tech.length ? "present" : "empty";
        }
      }
      if (bad) return;
      if (!addClaim(record, parsed.host)) return;
      http.push({
        location: parsed.location,
        observedAt,
        producer,
        status,
        techState,
        tech,
      });
      return;
    }
    if (producer === "katana") {
      const req = isRecord(rec.request) ? rec.request : null;
      const raw =
        req && req.endpoint !== undefined
          ? req.endpoint
          : rec.endpoint;
      if (raw === undefined) return defect(record, "Missing URL");
      const parsed = parseUrl(raw);
      if (!parsed) return defect(record, "Invalid URL");
      let status: number | null = null,
        bad = false;
      if (rec.response !== undefined) {
        if (!isRecord(rec.response)) {
          defect(record, "Invalid response");
          bad = true;
        } else if (rec.response.status_code !== undefined) {
          status = validStatus(rec.response.status_code);
          if (status === null) {
            defect(record, "Invalid status code");
            bad = true;
          }
        }
      }
      if (bad) return;
      if (!addClaim(record, parsed.host)) return;
      http.push({
        location: parsed.location,
        observedAt,
        producer,
        status,
        techState: "missing",
        tech: [],
      });
      return;
    }
    if (producer === "nuclei") {
      let bad = false;
      const templateId = rec["template-id"];
      if (typeof templateId !== "string" || templateId.trim() === "") {
        defect(record, "Missing template-id");
        bad = true;
      }
      const info = rec.info;
      if (!isRecord(info)) {
        defect(record, "Missing info");
        bad = true;
      } else if (typeof info.severity !== "string") {
        defect(record, "Missing severity");
        bad = true;
      }
      const parsed = parseUrl(rec["matched-at"]);
      if (!parsed) {
        defect(record, "Invalid matched-at URL");
        bad = true;
      }
      if (bad || !parsed || typeof templateId !== "string") return;
      if (!inside(parsed.host)) return excludeFinding();
      const ruleId = identifierSafe(templateId) ? templateId : null;
      let severity = "note",
        sevUncertain = false;
      const word = ((info as Record<string, unknown>).severity as string)
        .trim()
        .toLowerCase();
      if (word === "critical" || word === "high") severity = "error";
      else if (word === "medium") severity = "warning";
      else if (word === "low" || word === "info") severity = "note";
      else sevUncertain = true;
      if (ruleId === null) uncertainRule++;
      if (sevUncertain) uncertainSeverity++;
      addFinding({
        producer,
        ruleId,
        templateId,
        location: parsed.location,
        parameter: null,
        severity,
        record,
        uncertainRule: ruleId === null,
        uncertainSeverity: sevUncertain,
      });
      return;
    }
  }

  if (producer === "zap-baseline" || producer === "zap-full") {
    let report: unknown;
    try {
      report = JSON.parse(text);
    } catch {
      defect(0, "Malformed JSON");
      return finish(null);
    }
    if (!isRecord(report) || !Array.isArray(report.site)) {
      defect(0, "Invalid ZAP report");
      return finish(null);
    }
    const alerts: Record<string, unknown>[] = [];
    for (const site of report.site) {
      if (!isRecord(site) || !Array.isArray(site.alerts)) {
        defect(0, "Invalid ZAP site");
        return finish(null);
      }
      for (const alert of site.alerts) {
        if (!isRecord(alert) || !Array.isArray(alert.instances)) {
          defect(0, "Invalid ZAP alert");
          return finish(null);
        }
        submitted += alert.instances.length;
        if (submitted > MAX_RECORDS) {
          defect(0, "Too many records");
          return finish(null);
        }
        alerts.push(alert);
      }
    }
    let record = 0;
    for (const alert of alerts) {
        for (const inst of alert.instances as unknown[]) {
          record++;
          if (!isRecord(inst)) {
            defect(record, "Invalid ZAP instance");
            continue;
          }
          const parsed = parseUrl(inst.uri);
          if (!parsed) {
            defect(record, "Invalid instance URI");
            continue;
          }
          let parameter: string | null = null;
          if (inst.param !== undefined && inst.param !== "") {
            if (typeof inst.param !== "string" || !PARAM_RE.test(inst.param)) {
              defect(record, "Invalid parameter");
              continue;
            }
            parameter = inst.param;
          }
          if (!inside(parsed.host)) {
            excludeFinding();
            continue;
          }
          let ruleText: string | null = null;
          if (typeof alert.pluginid === "string") ruleText = alert.pluginid;
          else if (
            typeof alert.pluginid === "number" &&
            Number.isInteger(alert.pluginid) &&
            alert.pluginid >= 0
          )
            ruleText = String(alert.pluginid);
          const ruleId =
            ruleText !== null && identifierSafe(ruleText) ? ruleText : null;
          let severity = "note",
            sevUncertain = false;
          const word =
            typeof alert.riskdesc === "string"
              ? (alert.riskdesc.trim().toLowerCase().split(/[\s(]/)[0] ?? "")
              : "";
          if (word === "high" || word === "critical") severity = "error";
          else if (word === "medium") severity = "warning";
          else if (word === "informational" || word === "low")
            severity = "note";
          else sevUncertain = true;
          if (ruleId === null) uncertainRule++;
          if (sevUncertain) uncertainSeverity++;
          addFinding({
            producer,
            ruleId,
            location: parsed.location,
            parameter,
            severity,
            record,
            uncertainRule: ruleId === null,
            uncertainSeverity: sevUncertain,
          });
        }
    }
  } else if (
    (producer === "subfinder" ||
      producer === "dnsx" ||
      producer === "httpx") &&
    text.trimStart().startsWith("[")
  ) {
    let arr: unknown;
    try {
      arr = JSON.parse(text);
    } catch {
      defect(0, "Malformed JSON");
      return finish(null);
    }
    if (!Array.isArray(arr)) {
      defect(0, "Expected record array");
      return finish(null);
    }
    submitted = arr.length;
    if (submitted > MAX_RECORDS) {
      defect(0, "Too many records");
      return finish(null);
    }
    arr.forEach((item, i) => {
      if (!isRecord(item)) defect(i + 1, "Expected record object");
      else process(item, i + 1);
    });
  } else {
    if (text === "") {
      defect(0, "Expected at least one record");
      return finish(null);
    }
    const lines = text
      .split("\n")
      .map((l) => (l.endsWith("\r") ? l.slice(0, -1) : l));
    if (text.endsWith("\n")) lines.pop();
    if (lines.length > MAX_RECORDS) {
      submitted = lines.length;
      defect(0, "Too many records");
      return finish(null);
    }
    lines.forEach((line, i) => {
      const record = i + 1;
      if (line.trim() === "") return defect(record, "Blank line");
      submitted++;
      let parsed: unknown;
      try {
        parsed = JSON.parse(line);
      } catch {
        return defect(record, "Malformed JSON");
      }
      if (!isRecord(parsed)) return defect(record, "Expected record object");
      process(parsed, record);
    });
  }

  if (submitted === 0 && !defects.length)
    defect(0, "Expected at least one record");
  if (defects.length) return finish(null);

  let envelope: Record<string, unknown>;
  if (
    (HOSTNAME_PRODUCERS.has(producer) && claims.length === 0) ||
    (!HOSTNAME_PRODUCERS.has(producer) && findings.length === 0)
  ) {
    defect(0, "No supported in-scope records");
    return finish(null);
  }
  if (HOSTNAME_PRODUCERS.has(producer)) {
    envelope = {
      format: "aegis-observations-v1",
      source: { name: producer, reference: sourceRef },
      observedAt,
      records,
    };
  } else {
    envelope = {
      format: "sarif-2.1.0",
      source: { name: producer, reference: sourceRef },
      observedAt,
      log: {
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: producer } },
            results: findingResults,
          },
        ],
      },
    };
  }
  return finish(envelope);
}
