export class Invalid extends Error {
  constructor(
    message: string,
    readonly status = 400,
  ) {
    super(message);
  }
}
export function requireInput(
  ok: unknown,
  message: string,
  status = 400,
): asserts ok {
  if (!ok) throw new Invalid(message, status);
}
export function object(v: unknown): Record<string, unknown> {
  requireInput(
    v !== null && typeof v === "object" && !Array.isArray(v),
    "Expected object",
  );
  return v as Record<string, unknown>;
}
function identifier(v: unknown): string {
  requireInput(
    typeof v === "string" && /^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(v),
    "Expected inert source or rule identifier",
  );
  return v;
}
export function domain(v: unknown): string {
  requireInput(
    typeof v === "string" &&
      v.length <= 255 &&
      /^[\p{L}\p{N}\p{M}.\-]+$/u.test(v),
    "Expected DNS name",
  );
  let host = "";
  try {
    host = new URL("https://" + v).hostname.replace(/\.$/, "");
  } catch {
    /* invalid IDNA */
  }
  const labels = host.split(".");
  requireInput(
    host.length <= 253 &&
      labels.length >= 2 &&
      !/^\d+$/.test(labels.at(-1)!) &&
      labels.every((x) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(x)),
    "Invalid DNS name",
  );
  return host;
}
export async function digest(data: BufferSource | string) {
  const hash = await crypto.subtle.digest(
    "SHA-256",
    typeof data === "string" ? new TextEncoder().encode(data) : data,
  );
  return Array.from(new Uint8Array(hash), (x) =>
    x.toString(16).padStart(2, "0"),
  ).join("");
}
export async function readBody(req: Request, limit = 8192) {
  requireInput(
    req.headers.get("content-type")?.split(";")[0]?.trim().toLowerCase() ===
      "application/json",
    "Expected application/json",
    415,
  );
  requireInput(
    Number(req.headers.get("content-length") ?? 0) <= limit,
    "Body too large",
    413,
  );
  const reader = req.body?.getReader();
  requireInput(reader, "Missing body");
  const bytes = new Uint8Array(limit);
  let n = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    if (value.byteLength > limit - n) {
      await reader.cancel();
      throw new Invalid("Body too large", 413);
    }
    bytes.set(value, n);
    n += value.byteLength;
  }
  const supplied = bytes.subarray(0, n);
  let parsed: unknown;
  try {
    parsed = JSON.parse(
      new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
        supplied,
      ),
    );
  } catch {
    throw new Invalid("Invalid UTF-8 JSON");
  }
  return { body: object(parsed), hash: await digest(supplied) };
}
export type Observation = { assetId: string; kind: string; host: string };
export type Finding = {
  fingerprint: string;
  producer: string;
  sourceRuleId: string | null;
  location: string;
  parameter: string | null;
  severity: string;
  uncertain: boolean;
};
export async function project(
  body: Record<string, unknown>,
  scope: { id: string; domain: string },
  snapshotId: string,
) {
  const source = object(body.source),
    sourceName = identifier(source.name),
    reference = identifier(source.reference);
  const ts = body.observedAt;
  requireInput(
    typeof ts === "string" &&
      /^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(
        ts,
      ) &&
      Number.isFinite(Date.parse(ts)) &&
      new Date(ts.slice(0, 10) + "T00:00:00Z").toJSON()?.slice(0, 10) ===
        ts.slice(0, 10),
    "Invalid observation timestamp",
  );
  const inside = (host: string) =>
    host === scope.domain || host.endsWith("." + scope.domain);
  const observations: Observation[] = [],
    findings: Finding[] = [];
  let excluded = 0,
    count = 0;
  const take = () => requireInput(++count <= 200, "Too many records", 413);
  const format = body.format;
  requireInput(
    format === "aegis-observations-v1" || format === "sarif-2.1.0",
    "Unsupported format",
  );
  if (format === "aegis-observations-v1") {
    requireInput(Array.isArray(body.records), "Expected records");
    for (const item of body.records) {
      take();
      const r = object(item),
        host = domain(r.host),
        value = domain(r.value);
      requireInput(
        (r.kind === "hostname" || r.kind === "certificate-name") &&
          host === value,
        "Expected matching hostname claim",
      );
      if (!inside(host)) {
        excluded++;
        continue;
      }
      observations.push({
        assetId: await digest(JSON.stringify([scope.id, r.kind, host])),
        kind: r.kind,
        host,
      });
    }
  } else {
    const log = object(body.log);
    requireInput(
      log.version === "2.1.0" &&
        Array.isArray(log.runs) &&
        log.runs.length <= 200,
      "Expected SARIF 2.1.0 runs",
    );
    for (const entry of log.runs) {
      const run = object(entry),
        producer = identifier(object(object(run.tool).driver).name);
      const results = run.results === undefined ? [] : run.results;
      requireInput(Array.isArray(results), "Expected results");
      for (const item of results) {
        const r = object(item);
        const message = object(r.message);
        requireInput(
          ["text", "markdown", "id"].some(
            (k) => typeof message[k] === "string",
          ) &&
            ["text", "markdown", "id"].every(
              (k) => message[k] === undefined || typeof message[k] === "string",
            ),
          "Invalid SARIF message",
        );
        const rule = r.ruleId === undefined ? null : identifier(r.ruleId),
          level = r.level === undefined ? "warning" : r.level;
        requireInput(
          typeof level === "string" &&
            ["none", "note", "warning", "error"].includes(level),
          "Invalid SARIF level",
        );
        const props = r.properties === undefined ? {} : object(r.properties);
        const exportedParameter = props["aegis/parameter"];
        const locs = r.locations === undefined ? [] : r.locations;
        requireInput(Array.isArray(locs), "Invalid locations");
        if (!locs.length) {
          take();
          excluded++;
        }
        for (const loc of locs) {
          take();
          const physical = object(loc).physicalLocation;
          if (physical === undefined) {
            excluded++;
            continue;
          }
          const artifact = object(physical).artifactLocation;
          if (artifact === undefined) {
            excluded++;
            continue;
          }
          const uri = object(artifact).uri;
          if (uri === undefined) {
            excluded++;
            continue;
          }
          requireInput(typeof uri === "string", "Invalid location URI");
          let url: URL;
          try {
            url = new URL(uri);
          } catch {
            excluded++;
            continue;
          }
          if (
            !["https:", "http:"].includes(url.protocol) ||
            !inside(url.hostname.toLowerCase().replace(/\.$/, ""))
          ) {
            excluded++;
            continue;
          }
          url.hostname = url.hostname.replace(/\.$/, "");
          const names = [...url.searchParams.keys()];
          const candidate =
            names.length === 0
              ? exportedParameter
              : names.length === 1
                ? names[0]
                : null;
          const parameter =
            typeof candidate === "string" &&
            /^[A-Za-z][\w-]{0,63}$/.test(candidate)
              ? candidate
              : null;
          // Any non-root path can contain private data; do not store or correlate it.
          const location = url.origin + "/",
            uncertain =
              !rule ||
              props["aegis/uncertain"] === true ||
              parameter !== null ||
              url.pathname !== "/" ||
              !/^https?:\/\/[^/?#@\\\s]+\/?$/i.test(uri);
          const f = {
            producer,
            sourceRuleId: rule,
            location,
            parameter,
            severity: String(level),
            uncertain,
            fingerprint: await digest(
              JSON.stringify(
                uncertain
                  ? [snapshotId, count]
                  : [scope.id, producer, rule, location, parameter],
              ),
            ),
          };
          requireInput(
            new TextEncoder().encode(JSON.stringify(f)).length <= 4096,
            "Projected record too large",
            413,
          );
          findings.push(f);
        }
      }
    }
  }
  const accepted = observations.length + findings.length;
  return {
    format,
    sourceName,
    reference,
    observedAt: new Date(ts).toISOString(),
    observations,
    findings,
    accepted,
    excluded,
    status: excluded ? (accepted ? "partial" : "unavailable") : "complete",
  };
}
