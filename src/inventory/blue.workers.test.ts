import { applyD1Migrations, env, type D1Migration } from "cloudflare:test";
import { beforeAll, beforeEach, expect, it, vi } from "vitest";
import { sha256Hex } from "../auth";
import type { Env } from "../env";
import worker from "../index";
import { SESSION_COOKIE } from "../session";
import { d1SessionStore } from "../session-store";

const e = env as unknown as Env & { TEST_MIGRATIONS: D1Migration[] },
  db = e.AEGIS_DB,
  origin = "https://aegis.test",
  operator = "operator@example.com",
  reviewer = "reviewer@example.com",
  token = "B".repeat(43),
  second = "C".repeat(43);
beforeAll(async () => {
  await applyD1Migrations(db, e.TEST_MIGRATIONS);
  for (const [key, email] of [[token, operator], [second, reviewer]]) {
    await d1SessionStore(db).create(
      await sha256Hex(key), email, Date.now(), Date.now() + 3600000,
    );
  }
});
beforeEach(async () => {
  await db.batch(
    ["blue_audit", "blue_grants", "inventory_events", "snapshots", "scopes"].map(
      (table) => db.prepare(`DELETE FROM ${table}`),
    ),
  );
});

function request(
  path: string,
  method = "GET",
  body?: unknown,
  headers: Record<string, string> = {},
  overrides: Partial<Env> = {},
) {
  return worker.fetch(
    new Request(`${origin}/api/${path}`, {
      method,
      headers: { cookie: `${SESSION_COOKIE}=${token}`, origin, "content-type": "application/json", ...headers },
      body: body instanceof ReadableStream ? body : JSON.stringify(body),
    }),
    { ...e, AEGIS_ROOTS: "example.com,example.net", ...overrides },
  );
}
type Page = { items: Record<string, unknown>[]; nextCursor: string | null; grant?: { id: string; at: string; expiresAt: string } | null };
async function get(path: string) {
  const res = await request(path);
  expect(res.status).toBe(200);
  return res.json<Page>();
}
const next = (path: string, page: Page) => {
  expect(page.nextCursor).toBeTruthy();
  return `${path}?cursor=${encodeURIComponent(page.nextCursor!)}`;
};
const empty = { grant: null, items: [], nextCursor: null };
const mapping = { producer: "fixture", sourceRuleId: "rule", advisoryId: "ADV-1" };
const edit = { version: 0, state: "in-progress", evidenceRef: "EVIDENCE-1" };
const claim = (host: string, kind = "hostname") => ({ host, kind, value: host });
const run = (
  level: string,
  uri = "https://www.example.com/",
  ruleId: string | null = "rule",
  name = "fixture",
) => ({
  tool: { driver: { name } },
  results: [{
    level, ruleId: ruleId ?? undefined, message: { text: "PRIVATE-MARKER" },
    locations: [{ physicalLocation: { artifactLocation: { uri } } }],
  }],
});
async function fixture(
  domain = "example.com",
  records = [claim(domain)],
  runs = [run("note", `https://${domain}/`)],
) {
  const res = await request("scopes", "POST", { domain });
  expect(res.ok).toBe(true);
  const { scopeId } = await res.json<{ scopeId: string }>();
  async function upload(data: object) {
    const imported = await request(`scopes/${scopeId}/imports`, "POST", {
      observedAt: "2026-12-11T10:00:00Z",
      source: { name: "sample", reference: "r01" },
      ...data,
    }, { "Idempotency-Key": crypto.randomUUID() });
    expect(imported.status).toBe(201);
    return (await imported.json<{ snapshotId: string }>()).snapshotId;
  }
  const [inventoryId, reportId] = await Promise.all([
    upload({ format: "aegis-observations-v1", records }),
    upload({ format: "sarif-2.1.0", log: { version: "2.1.0", runs } }),
  ]);
  const path = `scopes/${scopeId}/blue`, pair = { confirm: true, inventoryId, reportId };
  async function approve(mappings?: (typeof mapping)[]) {
    const response = await request(path, "POST", { ...pair, mappings });
    expect(response.status).toBe(201);
    return (await response.json<{ id: string }>()).id;
  }
  return { scopeId, path, pair, approve };
}

it("V3 V14 rechecks named staff and exact roots; removed approver cannot authorize review but another operator can revoke", async () => {
  const { path, pair, approve } = await fixture();
  expect(await get(path)).toEqual(empty);
  expect((await request(path)).headers.get("cache-control")).toBe("private, no-store");
  expect((await request(path, "GET", undefined, { cookie: "", authorization: "Bearer test" })).status).toBe(401);
  expect((await request(path, "POST", pair, { origin: "https://other.test" })).status).toBe(403);
  expect((await request(path, "POST", pair, {}, { WRITES_DISABLED: "true" })).status).toBe(503);
  const grant = await approve(), item = `${path}/${grant}/items/0`;
  for (const [url, method] of [[path, "GET"], [path + "/audit", "GET"], [item, "PATCH"],
    [item + "/history", "GET"], [`${path}/${grant}`, "DELETE"], [path, "POST"]]) {
    const response = await request(url, method, undefined, {}, { AEGIS_ROOTS: "www.example.com" });
    expect([403, 404]).toContain(response.status);
  }
  const allowed = { AEGIS_ALLOWED_EMAILS: reviewer };
  expect((await request(path, "GET", undefined, {}, allowed)).status).toBe(401);
  const review = (url: string, method = "GET", body?: unknown) =>
    request(url, method, body, { cookie: `${SESSION_COOKIE}=${second}` }, allowed);
  expect(await (await review(path)).json()).toMatchObject({
    grant: { id: grant, actor: operator, disabled: true },
    items: [],
    nextCursor: null,
  });
  expect((await review(path, "POST", pair)).status).toBe(409);
  expect((await review(item, "PATCH", edit)).status).toBe(409);
  expect((await review(item + "/history")).status).toBe(404);
  expect(await (await review(`${path}/${grant}`, "DELETE")).json()).toEqual({ revoked: true });
  expect(await get(path)).toEqual(empty);
  expect((await get(path + "/audit")).items).toMatchObject([
    { actor: reviewer, action: "blue-revoked" }, { actor: operator, action: "blue-approved" },
  ]);
});

it("V4 V7 rejects free-form, malformed, duplicate and oversized approvals before any write", async () => {
  const { path, pair } = await fixture();
  for (const invalid of [
    { confirm: 1 }, { comment: "PRIVATE-MARKER" }, { inventoryId: "https://example.com/" },
    { reportId: 1 }, { mappings: null }, { mappings: [null] },
    { mappings: [mapping, { ...mapping, advisoryId: "ADV-2" }] },
    { mappings: [{ ...mapping, producer: "SECRET-MARKER:other" }] },
    ...[{ extra: "PRIVATE-MARKER" }, { producer: "*" }, { sourceRuleId: "" },
      { advisoryId: "https://example.com/" }, { producer: "a".repeat(97) },
      { advisoryId: { note: "PRIVATE-MARKER" } }].map((x) => ({ mappings: [{ ...mapping, ...x }] })),
  ]) {
    expect((await request(path, "POST", { ...pair, ...invalid })).status).toBe(400);
  }
  const mappings = Array.from({ length: 200 }, (_, n) => ({ ...mapping, sourceRuleId: `R${n}` }));
  expect((await request(path, "POST", { ...pair, mappings: [...mappings, mapping] })).status).toBe(413);
  expect((await request(path, "POST", pair, { "content-type": "application/jsonp" })).status).toBe(415);
  const stream = (...chunks: string[]) => new ReadableStream<Uint8Array>({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
      controller.close();
    },
  });
  const limit = 256 * 1024;
  expect((await request(path, "POST", pair, { "content-length": String(limit + 1) })).status).toBe(413);
  expect((await request(path, "POST", stream("é".repeat(limit / 2), "!"))).status).toBe(413);
  expect((await get(path + "/audit")).items).toEqual([]);
  const body = JSON.stringify({ ...pair, mappings }).padEnd(limit);
  expect((await request(path, "POST", stream(body.slice(0, 20), body.slice(20)))).status).toBe(201);
});

it("V11 V15 rejects swapped, missing, unavailable, foreign and expired pairs; binds expiry and mutations to both sources", async () => {
  const a = await fixture(), b = await fixture("example.net"),
    bad = await fixture("example.com", [claim("unrelated.test")], [run("error", "https://unrelated.test/")]);
  for (const invalid of [
    { inventoryId: a.pair.reportId, reportId: a.pair.inventoryId },
    { inventoryId: "missing" }, { inventoryId: bad.pair.inventoryId },
    { reportId: bad.pair.reportId },
    { inventoryId: b.pair.inventoryId }, { reportId: b.pair.reportId },
  ]) {
    expect((await request(a.path, "POST", { ...a.pair, ...invalid })).status).toBe(409);
  }
  const expire = (id: string, at = "2000-01-01T00:00:00.000Z") =>
    db.prepare("UPDATE snapshots SET expiresAt=? WHERE id=?").bind(at, id).run();
  await expire(b.pair.inventoryId);
  expect((await request(b.path, "POST", b.pair)).status).toBe(409);
  await expire(b.pair.inventoryId, "2999-01-01T00:00:00.000Z");
  await expire(b.pair.reportId);
  expect((await request(b.path, "POST", b.pair)).status).toBe(409);
  const earlier = new Date(Date.now() + 86400000).toISOString();
  await expire(a.pair.reportId, earlier);
  const grant = await a.approve(), suffix = `/${grant}/items/0`;
  expect(await get(a.path)).toMatchObject({ grant: { id: grant, expiresAt: earlier } });
  expect(await get(b.path)).toEqual(empty);
  expect((await request(b.path + suffix, "PATCH", edit)).status).toBe(409);
  expect((await request(b.path + suffix + "/history")).status).toBe(404);
  expect((await request(`${b.path}/${grant}`, "DELETE")).ok).toBe(false);
  expect((await get(b.path + "/audit")).items).toEqual([]);
  await expire(a.pair.inventoryId);
  expect(await get(a.path)).toEqual(empty);
  expect((await request(a.path + suffix, "PATCH", edit)).status).toBe(409);
  expect((await request(a.path + suffix + "/history")).status).toBe(404);
});

it("V2 V6 V7 V15 ranks supplied levels only, exact hosts and exact certain rule pairs; leaves evidence immutable", async () => {
  const outbound = vi.fn().mockRejectedValue(new Error("Unexpected fetch"));
  vi.stubGlobal("fetch", outbound);
  try {
    const host = "www.example.com";
    const { path, pair, approve } = await fixture("example.com", [
      claim(host), claim(host, "certificate-name"), claim("external.test"),
    ], [
      run("none"), run("warning", `https://child.${host}/`, "Rule"),
      run("error", "https://WWW.EXAMPLE.COM.:8443/"),
      run("note", `https://user:PRIVATE-MARKER@${host}/?q=PRIVATE-MARKER`),
      run("error", "https://example.com/", null),
      run("warning", `https://${host}/`, "rule", "Fixture"), run("error", "https://external.test/"),
    ]);
    const source = `snapshots/${pair.reportId}/findings`, before = await get(source);
    const grant = await approve([mapping]), queue = await get(path);
    expect(queue).toMatchObject({
      grant: {
        id: grant, actor: operator,
        inventory: { id: pair.inventoryId, coverage: { status: "partial", accepted: 2, excluded: 1 } },
        report: { id: pair.reportId, attribution: "imported/unverified", source: { reference: "r01" },
          coverage: { status: "partial", accepted: 6, excluded: 1 } },
      },
      items: [
        { ordinal: 2, severity: "error", priority: "high", matchedHost: host, advisoryId: "ADV-1",
          state: "open", version: 0, evidenceRef: null },
        { ordinal: 4, sourceRuleId: null, matchedHost: null, advisoryId: null },
        { ordinal: 1, priority: "medium", matchedHost: null, advisoryId: null },
        { ordinal: 5, priority: "medium", matchedHost: host, advisoryId: null },
        { ordinal: 3, priority: "low", uncertain: true, parameter: "q", advisoryId: null },
        { ordinal: 0, priority: "informational", advisoryId: "ADV-1" },
      ], nextCursor: null,
    });
    expect(JSON.stringify(queue)).not.toMatch(/PRIVATE-MARKER|bodyHash|keyHash|mappings/);
    const item = `${path}/${grant}/items/2`;
    expect(await get(item + "/history")).toEqual({ items: [], nextCursor: null });
    expect((await request(item, "PATCH", edit)).status).toBe(200);
    expect((await get(path)).items[0]).toMatchObject({ ...edit, version: 1 });
    expect(await get(source)).toEqual(before);
    expect(outbound).not.toHaveBeenCalled();
  } finally {
    vi.unstubAllGlobals();
  }
});

it("V10 V15 pages all 200 occurrences, binds cursor and changes to one approval, isolates revocation and regrant", async () => {
  const hosts = Array.from({ length: 200 }, (_, n) => `h${n}.example.com`);
  const { path, pair, approve } = await fixture("example.com", hosts.map((h) => claim(h)),
    hosts.map((h, i) => run(i % 2 ? "error" : "note", `https://${h}/`)));
  const race = await Promise.all([request(path, "POST", pair), request(path, "POST", pair)]);
  expect(race.map((r) => r.status).sort()).toEqual([201, 409]);
  const { id } = await race.find((r) => r.ok)!.json<{ id: string }>();
  const first = await get(path), seen = [];
  let page = first;
  for (;;) {
    expect(page.items).toHaveLength(50);
    for (const item of page.items) {
      seen.push(item.ordinal);
      expect(item.matchedHost).toBe(hosts[Number(item.ordinal)]);
    }
    if (!page.nextCursor) break;
    page = await get(next(path, page));
  }
  const order = hosts.map((_, i) => i).sort((a, b) => b % 2 - a % 2 || a - b);
  expect(seen).toEqual(order);
  expect((await request(next(path + "/audit", first))).status).toBe(400);
  expect((await request(path + "?cursor=invalid")).status).toBe(400);
  const item = `${path}/${id}/items/1`;
  expect((await request(item, "PATCH", edit)).status).toBe(200);
  expect((await request(`${path}/${id}`, "DELETE")).status).toBe(200);
  expect(await get(path)).toEqual(empty);
  expect((await request(item + "/history")).status).toBe(404);
  expect((await request(item, "PATCH", { ...edit, version: 1 })).status).toBe(409);
  const replacement = await approve();
  expect(replacement).not.toBe(id);
  expect((await request(next(path, first))).status).toBe(400);
  expect((await get(path)).items[0]).toMatchObject({ ordinal: 1, version: 0, state: "open", evidenceRef: null });
  expect((await request(item, "PATCH", { ...edit, version: 1 })).status).toBe(409);
  expect((await get(path + "/audit")).items.map((x) => x.action)).toEqual([
    "blue-approved", "blue-revoked", "remediation", "blue-approved",
  ]);
}, 30000);

it("V15 V18 stale and invalid edits leave no change; audit failure rolls back approval and remediation", async () => {
  const { path, pair, approve } = await fixture();
  async function fault(url: string, method: string, body?: object) {
    await db.exec("CREATE TRIGGER fail_blue BEFORE INSERT ON blue_audit BEGIN SELECT RAISE(ABORT,'audit fault'); END;");
    try {
      expect((await request(url, method, body)).status).toBe(503);
    } finally {
      await db.exec("DROP TRIGGER fail_blue");
    }
  }
  await fault(path, "POST", pair);
  expect(await get(path)).toEqual(empty);
  const id = await approve(), item = `${path}/${id}/items/0`;
  await fault(`${path}/${id}`, "DELETE");
  expect((await get(path)).grant).toMatchObject({ id });
  for (const invalid of [
    { state: "resolved" }, { version: "0" }, { version: -1 }, { version: 0.5 },
    { evidenceRef: undefined }, { evidenceRef: "https://example.com/" },
    { evidenceRef: "PRIVATE MARKER" }, { notes: "PRIVATE-MARKER" },
  ]) {
    expect((await request(item, "PATCH", { ...edit, ...invalid })).status).toBe(400);
  }
  expect((await request(`${path}/${id}/items/1`, "PATCH", edit)).status).toBe(409);
  expect((await request(`${path}/${id}/items/1/history`)).status).toBe(404);
  expect((await request(`${path}/${id}/items/0e0`, "PATCH", edit)).status).toBe(400);
  await fault(item, "PATCH", edit);
  expect((await get(item + "/history")).items).toEqual([]);
  const race = await Promise.all(["mitigated", "verified"].map((state) =>
    request(item, "PATCH", { ...edit, state }),
  ));
  expect(race.map((r) => r.status).sort()).toEqual([200, 409]);
  const saved = await race.find((r) => r.ok)!.json<{ state: string }>();
  for (const version of [0, 2])
    expect((await request(item, "PATCH", { ...edit, version })).status).toBe(409);
  expect((await get(item + "/history")).items).toEqual([
    { state: saved.state, version: 1, evidenceRef: edit.evidenceRef, actor: operator, at: expect.any(String) },
  ]);
  const audit = await get(path + "/audit");
  expect(audit.items).toMatchObject([
    { action: "remediation", ordinal: 0, grantId: id }, { action: "blue-approved", grantId: id },
  ]);
  expect(JSON.stringify(audit)).not.toMatch(/evidenceRef|EVIDENCE-1|PRIVATE-MARKER/);
});

it("V11 V15 V18 stable history and minimal cross-kind audit pages survive later appends and exclude expired rows", async () => {
  const { path, scopeId, pair, approve } = await fixture();
  const seed = (id: string, at: string, until: string) => db.prepare(
    "INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt) VALUES(?,?,'rdap',?,?,?)",
  ).bind(id, scopeId, operator, at, until).run();
  await seed("expired", "2000-01-01T00:00:00.000Z", "2000-02-01T00:00:00.000Z");
  await seed("current", new Date().toISOString(), new Date(Date.now() + 86400000).toISOString());
  await db.prepare("UPDATE blue_grants SET revokedAt=?,revokedBy=? WHERE id='current'")
    .bind(new Date().toISOString(), operator).run();
  expect(await get(path)).toEqual(empty);
  const id = await approve(), item = `${path}/${id}/items/0`,
    history = item + "/history", audit = path + "/audit";
  expect((await request(`${path}/current`, "DELETE")).ok).toBe(false);
  const providerAudit = (await get(audit)).items;
  expect(providerAudit).toMatchObject([
    { action: "blue-approved" }, { action: "rdap-revoked" }, { action: "rdap-approved" },
  ]);
  expect(providerAudit.every((row) => row.grantId !== "expired")).toBe(true);
  const when = new Date().toISOString();
  await db.batch(Array.from({ length: 51 }, (_, i) => db.prepare(
    "INSERT INTO blue_changes(grantId,ordinal,version,state,evidenceRef,actor,at) VALUES(?,0,?,'open',?,?,?)",
  ).bind(id, i + 1, `ref-${i}`, operator, when)));
  const changes = await get(history), events = await get(audit);
  expect(changes.items).toHaveLength(50);
  expect(events.items).toHaveLength(50);
  expect((await request(next(history, events))).status).toBe(400);
  expect((await request(item, "PATCH", { ...edit, version: 51 })).status).toBe(200);
  expect(await get(next(history, changes))).toMatchObject({ items: [{ version: 1 }], nextCursor: null });
  const rest = await get(next(audit, events));
  expect(rest.items.map((row) => row.action)).toEqual([
    "remediation", "blue-approved", "rdap-revoked", "rdap-approved",
  ]);
  expect(rest.items[2].grantId).toBe("current");
  expect(Object.keys(rest.items[2]).sort()).toEqual(["action", "actor", "at", "grantId", "id", "ordinal", "status"]);
  expect(rest.nextCursor).toBeNull();
  const farFuture = "2999-01-01T00:00:00.000Z";
  await db.prepare("UPDATE snapshots SET expiresAt=? WHERE id IN (?,?)")
    .bind(farFuture, pair.inventoryId, pair.reportId).run();
  await db.prepare("UPDATE blue_grants SET expiresAt='2000-01-01T00:00:00.000Z' WHERE id=?").bind(id).run();
  expect(await get(path)).toEqual(empty);
  expect((await request(history)).status).toBe(404);
  expect((await request(item, "PATCH", { ...edit, version: 52 })).status).toBe(409);
  const before = Date.now(), replacement = await approve(), after = Date.now(),
    queue = await get(path), grant = queue.grant as { id: string; at: string; expiresAt: string };
  expect(replacement).not.toBe(id);
  expect(grant.id).toBe(replacement);
  expect(Date.parse(grant.expiresAt) - Date.parse(grant.at)).toBe(90 * 86400000);
  expect(Date.parse(grant.at)).toBeGreaterThanOrEqual(before - 1000);
  expect(Date.parse(grant.at)).toBeLessThanOrEqual(after + 1000);
});
