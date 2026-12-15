import { Hono } from "hono";
import type { Env } from "../env";
import { isAllowedEmail, parseAllowlist } from "../google-oidc";
import type { Api } from "../server/api";
import { approvedScope, revokeGrant, rootAllowed } from "./blue-shared";
import { domain, object, readBody, requireInput } from "./input";

export const rdap = new Hono<Api>({ strict: false });
const eligible = (name: string) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.(?:com|net)$/.test(name);
const now = "strftime('%Y-%m-%dT%H:%M:%fZ','now')";
const expiry = "strftime('%Y-%m-%dT%H:%M:%fZ','now','+90 days')";
const active = `g.kind='rdap' AND g.revokedAt IS NULL AND g.expiresAt>${now}`;

rdap.get("/scopes/:id/rdap", async (c) => {
  const { id, domain } = await approvedScope(c.env, c.req.param("id"));
  const db = c.env.AEGIS_DB;
  const [grants, checks] = await db.batch([
    db.prepare(
      `SELECT id,actor,at,expiresAt FROM blue_grants g WHERE scopeId=? AND ${active} LIMIT 1`,
    ).bind(id),
    db.prepare(
      `SELECT at,outcome,registeredAt,registrationExpiresAt FROM rdap_checks
       WHERE scopeId=? AND expiresAt>${now} AND outcome<>'pending' ORDER BY day DESC LIMIT 1`,
    ).bind(id),
  ]);
  return c.json({
    eligible: eligible(domain),
    termsApproved: c.env.RDAP_TERMS_APPROVED === "true",
    grant: grants.results[0] ?? null,
    latest: checks.results[0] ?? null,
  });
});

rdap.post("/scopes/:id/rdap", async (c) => {
  const { id, domain } = await approvedScope(c.env, c.req.param("id"));
  requireInput(c.env.RDAP_TERMS_APPROVED === "true", "RDAP terms not approved", 403);
  requireInput(eligible(domain), "RDAP requires a two-label .com or .net root");
  const { body } = await readBody(c.req.raw);
  requireInput(body.confirm === true && Object.keys(body).length === 1, "Expected confirmation only");
  const grant = await c.env.AEGIS_DB.prepare(
    `INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt)
     SELECT ?,s.id,'rdap',?,${now},${expiry} FROM scopes s
     WHERE s.id=? AND s.domain=? AND NOT EXISTS (
       SELECT 1 FROM blue_grants g WHERE g.scopeId=s.id AND ${active}
     ) RETURNING id`,
  ).bind(crypto.randomUUID(), c.get("actor"), id, domain).first<{ id: string }>();
  requireInput(grant, "Approval already exists or scope changed", 409);
  return c.json(grant, 201);
});

rdap.delete("/scopes/:id/rdap/:grantId", async (c) => {
  const { id } = await approvedScope(c.env, c.req.param("id"));
  await revokeGrant(c.env.AEGIS_DB, id, "rdap", c.req.param("grantId"), c.get("actor"));
  return c.json({ revoked: true });
});

const maxBytes = 64 * 1024;
const unavailable = { outcome: "unavailable", registeredAt: null, registrationExpiresAt: null };

function utc(value: unknown): string | null {
  if (typeof value !== "string" ||
    !/^\d{4}-\d\d-\d\dT(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?(?:Z|[+-]\d\d:\d\d)$/.test(value) ||
    !Number.isFinite(Date.parse(value))) return null;
  // Date.parse silently rolls impossible dates such as February 30 into March.
  const day = value.slice(0, 10), parsedDay = Date.parse(day);
  const offset = value.slice(-6);
  if (!Number.isFinite(parsedDay) || new Date(parsedDay).toISOString().slice(0, 10) !== day ||
    (value.at(-1) !== "Z" && (Number(offset.slice(1, 3)) > 23 || Number(offset.slice(4, 6)) > 59))) return null;
  const date = new Date(value).toISOString();
  return /^\d{4}-/.test(date) ? date : null;
}

function project(name: string, bytes: Uint8Array) {
  const data = object(JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)));
  if (data.objectClassName !== "domain" || typeof data.ldhName !== "string" ||
    !/^[A-Za-z0-9.-]+$/.test(data.ldhName) || data.ldhName.toLowerCase() !== name ||
    !Array.isArray(data.events)) return unavailable;
  let registeredAt: string | null = null, registrationExpiresAt: string | null = null;
  for (const item of data.events) {
    if (!item || typeof item !== "object" || Array.isArray(item)) continue;
    const event = item as Record<string, unknown>;
    if (event.eventAction === "registration") registeredAt ??= utc(event.eventDate);
    if (event.eventAction === "expiration") registrationExpiresAt ??= utc(event.eventDate);
  }
  if (!registeredAt && !registrationExpiresAt) return unavailable;
  return {
    outcome: registeredAt && registrationExpiresAt ? "ok" : "partial",
    registeredAt, registrationExpiresAt,
  };
}

async function lookup(name: string, request: typeof fetch, timeoutMs: number) {
  const controller = new AbortController();
  let reader: ReadableStreamDefaultReader<Uint8Array> | undefined;
  let timer: ReturnType<typeof setTimeout> | null = null;
  async function read() {
    const tld = name.endsWith(".com") ? "com" : "net";
    const init = {
      redirect: "error", credentials: "omit", signal: controller.signal,
      headers: { Accept: "application/rdap+json" },
    } as const;
    const res = await request(`https://rdap.verisign.com/${tld}/v1/domain/${name}`, init);
    if (controller.signal.aborted) {
      void res.body?.cancel().catch(() => {});
      return unavailable;
    }
    if (!res.body) return unavailable;
    reader = res.body.getReader();
    if (res.status !== 200 || res.redirected || Number(res.headers.get("content-length")) > maxBytes) return unavailable;
    const bytes = new Uint8Array(maxBytes);
    let used = 0;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) return project(name, bytes.subarray(0, used));
      if (!value.byteLength || value.byteLength > maxBytes - used) return unavailable;
      bytes.set(value, used);
      used += value.byteLength;
    }
  }
  // A stalled reader or transport may not reject when the request is aborted.
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => reject(new Error()), timeoutMs);
  });
  try {
    return await Promise.race([read(), deadline]);
  } catch {
    return unavailable;
  } finally {
    clearTimeout(timer);
    if (reader) void reader.cancel().catch(() => {});
    controller.abort();
  }
}

type Candidate = { scopeId: string; id: string; domain: string; actor: string };
const enabled = (env: Env) => env.RDAP_TERMS_APPROVED === "true" && env.WRITES_DISABLED !== "true";
const allowed = (env: Env, grant: Candidate) => enabled(env) && eligible(grant.domain) &&
  rootAllowed(env, grant.domain) && isAllowedEmail(grant.actor, parseAllowlist(env.AEGIS_ALLOWED_EMAILS));
const grants = `FROM blue_grants g JOIN scopes s ON s.id=g.scopeId WHERE ${active}`;
const current = `EXISTS (SELECT 1 ${grants} AND g.scopeId=?1 AND g.id=?2 AND s.domain=?3 AND g.actor=?4)`;
const pending = "scopeId=?1 AND grantId=?2 AND day=?5 AND outcome='pending'";

export async function runRdap(env: Env, request: typeof fetch = fetch, timeoutMs = 5000) {
  if (!enabled(env)) return;
  const db = env.AEGIS_DB, staff = parseAllowlist(env.AEGIS_ALLOWED_EMAILS);
  let roots: string[];
  try {
    roots = env.AEGIS_ROOTS.split(",").map((x) => domain(x.trim())).filter(eligible);
  } catch {
    return;
  }
  if (!roots.length || !staff.size) return;
  // Filter before LIMIT so a removed operator or root cannot block other grants.
  const grant = await db.prepare(
    `SELECT g.scopeId,g.id,s.domain,g.actor ${grants}
     AND s.domain IN (SELECT value FROM json_each(?))
     AND lower(g.actor) IN (SELECT value FROM json_each(?))
     AND NOT EXISTS (SELECT 1 FROM rdap_checks WHERE scopeId=s.id AND day=date('now'))
     ORDER BY (SELECT max(day) FROM rdap_checks WHERE scopeId=s.id),g.at,g.id LIMIT 1`,
  ).bind(JSON.stringify(roots), JSON.stringify([...staff])).first<Candidate>();
  if (!grant || !allowed(env, grant)) return;
  const keys = [grant.scopeId, grant.id, grant.domain, grant.actor];
  const reserved = await db.prepare(
    `INSERT INTO rdap_checks(scopeId,day,grantId,at,outcome,expiresAt)
     SELECT ?1,date('now'),?2,${now},'pending',${expiry} WHERE ${current}
     ON CONFLICT(scopeId,day) DO NOTHING RETURNING day`,
  ).bind(...keys).first<{ day: string }>();
  if (!reserved) return;
  const params = [...keys, reserved.day];
  const ready = await db.prepare(
    `SELECT 1 FROM rdap_checks WHERE ${pending} AND day=date('now') AND ${current}`,
  ).bind(...params).first();
  if (ready && allowed(env, grant) && new Date().toISOString().slice(0, 10) === reserved.day) {
    const result = await lookup(grant.domain, request, timeoutMs);
    if (allowed(env, grant)) {
      const published = await db.prepare(
        `UPDATE rdap_checks SET outcome=?6,registeredAt=?7,registrationExpiresAt=?8
         WHERE ${pending} AND ${current} RETURNING scopeId`,
      ).bind(...params, result.outcome, result.registeredAt, result.registrationExpiresAt).first();
      if (published) return;
    }
  }
  if (env.WRITES_DISABLED !== "true") {
    await db.prepare(
      `UPDATE rdap_checks SET outcome='revoked' WHERE scopeId=? AND grantId=? AND day=?
       AND outcome='pending' RETURNING scopeId`,
    ).bind(grant.scopeId, grant.id, reserved.day).first();
  }
}
