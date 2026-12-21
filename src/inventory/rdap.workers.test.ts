import { applyD1Migrations, env, type D1Migration } from "cloudflare:test";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";
import type { Env } from "../env";
import worker from "../index";
import { runRdap } from "./rdap";

// Authentication is synthetic: these tests never read or write session storage.
vi.mock("../session", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../session")>()),
  currentSession: async (request: Request) => {
    const cookie = request.headers.get("cookie") ?? "";
    const email = cookie === `__Host-aegis_session=${"R".repeat(43)}` ? "operator@example.com"
      : cookie === `__Host-aegis_session=${"S".repeat(43)}` ? "reviewer@example.com" : null;
    return email ? { email, expiresAt: Date.now() + 3600000 } : null;
  },
}));

const e = env as unknown as Env & { TEST_MIGRATIONS: D1Migration[] },
  db = e.AEGIS_DB,
  origin = "https://aegis.test",
  operator = "operator@example.com",
  reviewer = "reviewer@example.com",
  token = "R".repeat(43),
  second = "S".repeat(43);
beforeAll(() => applyD1Migrations(db, e.TEST_MIGRATIONS));
async function clearFixtures() {
  await db.batch(
    ["blue_audit", "rdap_checks", "blue_grants", "inventory_events", "snapshots", "scopes"].map(
      (table) => db.prepare(`DELETE FROM ${table}`),
    ),
  );
}
beforeEach(clearFixtures);
afterEach(() => vi.unstubAllGlobals());

const mockFetch = () => vi.fn<typeof fetch>(async () => { throw Error("unexpected fetch"); });
const runEnv = (overrides: Partial<Env> = {}) => ({
  ...e,
  AEGIS_ROOTS: "example.com,example.net",
  AEGIS_ALLOWED_EMAILS: `${operator},${reviewer}`,
  RDAP_TERMS_APPROVED: "true",
  ...overrides,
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
      headers: { cookie: `__Host-aegis_session=${token}`, origin, "content-type": "application/json", ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
    runEnv(overrides),
  );
}
async function scope(name = "example.com") {
  const res = await request("scopes", "POST", { domain: name });
  expect(res.status).toBe(201);
  return (await res.json<{ scopeId: string }>()).scopeId;
}
async function grant(name = "example.com") {
  const scopeId = await scope(name);
  const res = await request(`scopes/${scopeId}/rdap`, "POST", { confirm: true });
  expect(res.status).toBe(201);
  return { scopeId, grantId: (await res.json<{ id: string }>()).id };
}
function rdapResponse(name: string, extra: Record<string, unknown> = {}) {
  return new Response(JSON.stringify({
    objectClassName: "domain",
    ldhName: name.toUpperCase(),
    entities: [{ roles: ["registrant"], vcardArray: ["vcard", [["fn", {}, "text", "SECRET-MARKER"]]] }],
    events: [
      { eventAction: "registration", eventDate: "2001-02-03T00:00:00Z" },
      { eventAction: "expiration", eventDate: "2030-04-05T02:00:00+02:00" },
      { eventAction: "last changed", eventDate: "2040-01-01T00:00:00Z" },
    ],
    links: [{ rel: "self", href: "https://example.invalid/SECRET-MARKER" }],
    ...extra,
  }), { status: 200, headers: { "content-type": "application/rdap+json", "x-secret": "SECRET-MARKER" } });
}
function fixed(name: string) {
  const f = mockFetch();
  f.mockResolvedValue(rdapResponse(name));
  return f;
}
async function result(scopeId: string) {
  return db.prepare("SELECT outcome,registeredAt,registrationExpiresAt FROM rdap_checks WHERE scopeId=?")
    .bind(scopeId).first<{ outcome: string; registeredAt: string | null; registrationExpiresAt: string | null }>();
}
const ok = {
  outcome: "ok", registeredAt: "2001-02-03T00:00:00.000Z", registrationExpiresAt: "2030-04-05T00:00:00.000Z",
};
async function noSecrets(scopeId: string) {
  const surfaces = [
    await (await request(`scopes/${scopeId}/rdap`)).text(),
    JSON.stringify(await db.prepare("SELECT * FROM rdap_checks").all()),
    JSON.stringify(await db.prepare("SELECT * FROM blue_audit").all()),
    JSON.stringify(await db.prepare("SELECT * FROM blue_grants").all()),
  ];
  for (const surface of surfaces) expect(surface).not.toContain("SECRET-MARKER");
}

describe("RDAP HTTP grants", () => {
  it("V14 enforces staff, origin, root, write pause, exact terms and exact body", async () => {
    const id = await scope(), path = `scopes/${id}/rdap`;
    expect(await (await request(path)).json()).toEqual({ eligible: true, termsApproved: true, grant: null, latest: null });
    expect((await request(path, "GET", undefined, { cookie: "", authorization: "Bearer ignored" })).status).toBe(401);
    expect((await request(path, "GET", undefined, {}, { AEGIS_ALLOWED_EMAILS: reviewer })).status).toBe(401);
    expect((await request(path, "GET", undefined, {}, { AEGIS_ROOTS: "www.example.com" })).status).toBe(403);
    expect((await request(path, "POST", { confirm: true }, { origin: "https://other.test" })).status).toBe(403);
    expect((await request(path, "POST", { confirm: true }, {}, { WRITES_DISABLED: "true" })).status).toBe(503);
    for (const terms of [undefined, "false", "True", "true "]) {
      expect((await request(path, "POST", { confirm: true }, {}, { RDAP_TERMS_APPROVED: terms })).status).toBe(403);
    }
    for (const body of [{}, { confirm: 1 }, { confirm: true, extra: "SECRET-MARKER" }]) {
      expect((await request(path, "POST", body)).status).toBe(400);
    }
    expect(await db.prepare("SELECT count(*) AS n FROM blue_grants").first<number>("n")).toBe(0);
    const race = await Promise.all([request(path, "POST", { confirm: true }), request(path, "POST", { confirm: true })]);
    expect(race.map((r) => r.status).sort()).toEqual([201, 409]);
    const { grant: active } = await (await request(path)).json<{ grant: { actor: string; at: string; expiresAt: string } }>();
    expect(active.actor).toBe(operator);
    expect(Date.parse(active.expiresAt) - Date.parse(active.at)).toBe(90 * 86400000);
    await noSecrets(id);
  });

  it("V14 rejects non-two-label scopes and permits another named operator to revoke with terms disabled", async () => {
    await db.prepare("INSERT INTO scopes(id,domain,actor,createdAt) VALUES('sub','www.example.com',?,?)")
      .bind(operator, new Date().toISOString()).run();
    const subEnv = { AEGIS_ROOTS: "example.com,www.example.com" };
    expect(await (await request("scopes/sub/rdap", "GET", undefined, {}, subEnv)).json()).toMatchObject({ eligible: false });
    expect((await request("scopes/sub/rdap", "POST", { confirm: true }, {}, subEnv)).status).toBe(400);
    const { scopeId, grantId } = await grant(), path = `scopes/${scopeId}/rdap`;
    const headers = { cookie: `__Host-aegis_session=${second}` }, disabled = { RDAP_TERMS_APPROVED: undefined, AEGIS_ALLOWED_EMAILS: reviewer };
    expect((await request(`${path}/${grantId}`, "DELETE", undefined, headers, { ...disabled, AEGIS_ROOTS: "example.net" })).status).toBe(403);
    expect((await request(`${path}/${grantId}`, "DELETE", undefined, headers, { ...disabled, WRITES_DISABLED: "true" })).status).toBe(503);
    expect(await (await request(`${path}/${grantId}`, "DELETE", undefined, headers, disabled)).json()).toEqual({ revoked: true });
    expect(await (await request(path, "GET", undefined, headers, disabled)).json()).toMatchObject({ termsApproved: false, grant: null });
    expect((await request(`${path}/${grantId}`, "DELETE", undefined, headers, disabled)).status).toBe(409);
  });

  it("V2 HTTP and import paths make no provider requests", async () => {
    const f = mockFetch();
    vi.stubGlobal("fetch", f);
    const { scopeId, grantId } = await grant(), path = `scopes/${scopeId}/rdap`;
    expect((await request(path)).status).toBe(200);
    expect((await request(path, "POST", { confirm: true })).status).toBe(409);
    expect((await request(`scopes/${scopeId}/imports`, "POST", {
      format: "aegis-observations-v1", observedAt: "2026-12-11T10:00:00Z",
      source: { name: "fixture", reference: "fixture" }, records: [],
    }, { "Idempotency-Key": "fixture-key-12345" })).status).toBe(201);
    expect((await request(`${path}/${grantId}`, "DELETE")).status).toBe(200);
    expect(f).not.toHaveBeenCalled();
    expect(await db.prepare("SELECT count(*) AS n FROM rdap_checks").first<number>("n")).toBe(0);
  });
});

describe("RDAP scheduled checks", () => {
  for (const [name, tld] of [["example.com", "com"], ["example.net", "net"]]) {
    it(`V16 V17 projects ${tld} dates from fixed provider URL only`, async () => {
      const { scopeId } = await grant(name);
      const f = fixed(name);
      await runRdap(runEnv(), f);
      expect(f).toHaveBeenCalledTimes(1);
      expect(f.mock.calls[0]?.[0]).toBe(`https://rdap.verisign.com/${tld}/v1/domain/${name}`);
      expect(f.mock.calls[0]?.[1]).toMatchObject({ redirect: "error", credentials: "omit" });
      const headers = new Headers(f.mock.calls[0]?.[1]?.headers);
      expect(headers.get("cookie")).toBeNull();
      expect(headers.get("authorization")).toBeNull();
      expect(await result(scopeId)).toEqual(ok);
      expect(await (await request(`scopes/${scopeId}/rdap`)).json()).toMatchObject({ latest: expect.objectContaining(ok) });
      await noSecrets(scopeId);
      expect(await db.prepare("SELECT count(*) AS n FROM blue_audit WHERE action='rdap-check'").first<number>("n")).toBe(2);
    });
  }

  it("V17 reports partial dates and hides expired evidence", async () => {
    const { scopeId } = await grant(), f = fixed("example.com");
    f.mockResolvedValue(rdapResponse("example.com", { events: [
      { eventAction: "registration", eventDate: "2001-02-03T00:00:00Z" },
      { eventAction: "expiration", eventDate: "2030-02-30T00:00:00Z" },
    ] }));
    await runRdap(runEnv(), f);
    expect(await result(scopeId)).toEqual({ outcome: "partial", registeredAt: ok.registeredAt, registrationExpiresAt: null });
    await db.prepare("UPDATE rdap_checks SET expiresAt='2000-01-01T00:00:00.000Z' WHERE scopeId=?").bind(scopeId).run();
    expect(await (await request(`scopes/${scopeId}/rdap`)).json()).toMatchObject({ latest: null });
  });

  it("V17 failures, redirects, malformed, oversized chunked and stalled bodies never expose raw data", async () => {
    for (const kind of ["network", "redirect", "malformed", "mismatch", "wrong-class", "oversize", "header-timeout", "body-timeout"]) {
      await clearFixtures();
      const { scopeId } = await grant(), f = mockFetch();
      if (kind === "network") f.mockRejectedValue(Error("SECRET-MARKER"));
      if (kind === "redirect") f.mockResolvedValue(new Response(null, { status: 302, headers: { location: "https://example.invalid/SECRET-MARKER" } }));
      if (kind === "malformed") f.mockResolvedValue(new Response("SECRET-MARKER"));
      if (kind === "mismatch") f.mockResolvedValue(rdapResponse("other.com"));
      if (kind === "wrong-class") f.mockResolvedValue(rdapResponse("example.com", { objectClassName: "entity" }));
      if (kind === "oversize") f.mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
        start(c) { c.enqueue(new Uint8Array(40000)); c.enqueue(new Uint8Array(30000)); c.close(); },
      })));
      if (kind === "header-timeout") f.mockImplementation(() => new Promise<Response>(() => {}));
      if (kind === "body-timeout") f.mockResolvedValue(new Response(new ReadableStream<Uint8Array>({
        start(c) { c.enqueue(new TextEncoder().encode('{"SECRET-MARKER":')); },
      })));
      await runRdap(runEnv(), f, 10);
      expect(await result(scopeId), kind).toEqual({ outcome: "unavailable", registeredAt: null, registrationExpiresAt: null });
      expect(f, kind).toHaveBeenCalledTimes(1);
      await noSecrets(scopeId);
    }
  });

  it("V16 same-day concurrent failed attempts and revoke/regrant consume one reservation", async () => {
    const { scopeId, grantId } = await grant(), f = mockFetch();
    f.mockRejectedValue(Error("SECRET-MARKER"));
    await Promise.all([runRdap(runEnv(), f), runRdap(runEnv(), f)]);
    expect(f).toHaveBeenCalledTimes(1);
    expect(await result(scopeId)).toEqual({ outcome: "unavailable", registeredAt: null, registrationExpiresAt: null });
    expect(await db.prepare("SELECT count(*) AS n FROM blue_audit WHERE action='rdap-check'").first<number>("n")).toBe(2);
    expect((await request(`scopes/${scopeId}/rdap/${grantId}`, "DELETE")).status).toBe(200);
    const res = await request(`scopes/${scopeId}/rdap`, "POST", { confirm: true });
    expect(res.status).toBe(201);
    expect((await res.json<{ id: string }>()).id).not.toBe(grantId);
    await runRdap(runEnv(), f);
    expect(f).toHaveBeenCalledTimes(1);
    await noSecrets(scopeId);
  });

  it("V16 absent terms, paused writes, removed root/staff, revoked and expired grants never fetch", async () => {
    for (const kind of ["terms-absent", "terms-false", "writes", "root", "staff", "revoked", "expired"]) {
      await clearFixtures();
      const { scopeId } = await grant(), f = mockFetch();
      const overrides: Partial<Env> = {};
      if (kind === "terms-absent") overrides.RDAP_TERMS_APPROVED = undefined;
      if (kind === "terms-false") overrides.RDAP_TERMS_APPROVED = "false";
      if (kind === "writes") overrides.WRITES_DISABLED = "true";
      if (kind === "root") overrides.AEGIS_ROOTS = "example.net";
      if (kind === "staff") overrides.AEGIS_ALLOWED_EMAILS = reviewer;
      if (kind === "revoked") await db.prepare("UPDATE blue_grants SET revokedAt=?,revokedBy=?").bind(new Date().toISOString(), operator).run();
      if (kind === "expired") await db.exec("UPDATE blue_grants SET expiresAt='2000-01-01T00:00:00.000Z'");
      await runRdap(runEnv(overrides), f);
      expect(f, kind).not.toHaveBeenCalled();
      expect(await result(scopeId), kind).toBeNull();
    }
  });

  it("V16 revoked grant during provider response cannot publish stale dates", async () => {
    const { scopeId } = await grant(), f = mockFetch();
    f.mockImplementation(async () => {
      await db.prepare("UPDATE blue_grants SET revokedAt=?,revokedBy=?").bind(new Date().toISOString(), operator).run();
      return rdapResponse("example.com");
    });
    await runRdap(runEnv(), f);
    expect(await result(scopeId)).toEqual({ outcome: "revoked", registeredAt: null, registrationExpiresAt: null });
    await noSecrets(scopeId);
  });

  it("V16 removed earlier grantors and roots cannot starve an eligible scope", async () => {
    const bad = await grant(), good = await grant("example.net");
    await db.prepare("UPDATE scopes SET domain='www.example.com' WHERE id=?").bind(bad.scopeId).run();
    await db.prepare("UPDATE blue_grants SET actor='removed@example.com' WHERE scopeId=?").bind(bad.scopeId).run();
    const f = fixed("example.net");
    await runRdap(runEnv(), f);
    expect(f).toHaveBeenCalledTimes(1);
    expect(f.mock.calls[0]?.[0]).toBe("https://rdap.verisign.com/net/v1/domain/example.net");
    expect(await result(good.scopeId)).toEqual(ok);
    expect(await result(bad.scopeId)).toBeNull();
  });
});
