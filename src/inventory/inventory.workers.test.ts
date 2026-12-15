import {
  applyD1Migrations,
  env,
  SELF,
  type D1Migration,
} from "cloudflare:test";
import { beforeAll, beforeEach, describe, it, expect } from "vitest";
import type { Env } from "../env";
import { sha256Hex } from "../auth";
import { SESSION_COOKIE } from "../session";
import { d1SessionStore } from "../session-store";
import { approvedScope, revokeGrant, rootAllowed } from "./blue-shared";
import { expiry, purge } from "./store";
const e = env as unknown as Env & { TEST_MIGRATIONS: D1Migration[] },
  db = e.AEGIS_DB,
  origin = "https://aegis.test",
  token = "J".repeat(43),
  cookie = `${SESSION_COOKIE}=${token}`;
beforeAll(async () => {
  await applyD1Migrations(db, e.TEST_MIGRATIONS);
  await d1SessionStore(db).create(
    await sha256Hex(token),
    "operator@example.com",
    Date.now(),
    Date.now() + 3600000,
  );
});
beforeEach(async () => {
  await db.batch(
    [
      "blue_audit",
      "rdap_checks",
      "blue_grants",
      "inventory_events",
      "snapshots",
      "scopes",
    ].map((t) => db.prepare(`DELETE FROM ${t}`)),
  );
});
const request = (
  url: string,
  method = "GET",
  body?: unknown,
  headers: Record<string, string> = {},
) =>
  SELF.fetch(origin + "/api/" + url, {
    method,
    headers: { cookie, origin, "content-type": "application/json", ...headers },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
const sample = {
  format: "aegis-observations-v1",
  observedAt: "2026-12-11T10:00:00Z",
  source: { name: "fixture", reference: "r1" },
  records: [{ host: "example.com", kind: "hostname", value: "example.com" }],
};
async function root() {
  const r = await request("scopes", "POST", { domain: "Example.com." });
  expect(r.ok).toBe(true);
  return (await r.json<{ scopeId: string }>()).scopeId;
}
const upload = (id: string, key: string, body: object = sample) =>
  request(`scopes/${id}/imports`, "POST", body, {
    "Idempotency-Key": key.padEnd(16, "_"),
  });
describe("inventory acceptance", () => {
  it("V3 requires a currently allowed named actor, same origin and private cache", async () => {
    expect(
      (
        await request(
          "scopes",
          "POST",
          { domain: "example.com" },
          { origin: "https://other.example" },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await request("scopes", "GET", undefined, {
          cookie: "",
          authorization: "Bearer test-key",
        })
      ).status,
    ).toBe(401);
    const t = "K".repeat(43);
    await d1SessionStore(db).create(
      await sha256Hex(t),
      "removed@example.com",
      Date.now(),
      Date.now() + 30000,
    );
    expect(
      (
        await request("scopes", "GET", undefined, {
          cookie: `${SESSION_COOKIE}=${t}`,
        })
      ).status,
    ).toBe(401);
    expect((await request("scopes")).headers.get("cache-control")).toBe(
      "private, no-store",
    );
  });
  it("V5 concurrent replay returns one receipt; conflicting hash rejected; batch failure rolls back", async () => {
    const id = await root(),
      rs = await Promise.all([upload(id, "race"), upload(id, "race")]);
    expect(rs.map((x) => x.status)).toEqual([201, 201]);
    expect(await rs[0]!.json()).toEqual(await rs[1]!.json());
    expect((await upload(id, "race", { ...sample, records: [] })).status).toBe(
      409,
    );
    await db.exec(
      "CREATE TRIGGER fault BEFORE INSERT ON observations BEGIN SELECT RAISE(ABORT,'fault'); END;",
    );
    try {
      expect((await upload(id, "afterfault")).status).toBe(503);
      expect(
        await db.prepare("SELECT COUNT(*) FROM snapshots").first("COUNT(*)"),
      ).toBe(1);
    } finally {
      await db.exec("DROP TRIGGER fault");
    }
    expect((await upload(id, "afterfault")).ok).toBe(true);
  });
  it("V2 V6 V7 V8 imports inert SARIF, removes secrets, exports coverage and tracks triage conflicts", async () => {
    const id = await root(),
      r = {
        level: "note",
        ruleId: "missing-header",
        message: { text: "SECRET-MARKER" },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri: "https://user:SECRET-MARKER@example.com/PRIVATE-PATH?q=SECRET-MARKER",
              },
            },
          },
        ],
      };
    const imported = await upload(id, "sarif", {
      ...sample,
      format: "sarif-2.1.0",
      log: {
        version: "2.1.0",
        runs: [
          {
            tool: { driver: { name: "fixture" } },
            results: [r, { ...r, locations: [] }],
          },
        ],
      },
    });
    expect(imported.status).toBe(201);
    const { snapshotId, status } = await imported.json<{
      snapshotId: string;
      status: string;
    }>();
    expect(status).toBe("partial");
    const { items } = await (
      await request(`snapshots/${snapshotId}/findings`)
    ).json<{
      items: { fingerprint: string; uncertain: number; location: string }[];
    }>();
    expect(items[0]?.uncertain).toBe(1);
    expect(items[0]?.location).toBe("https://example.com/");
    expect(JSON.stringify(items)).not.toContain("PRIVATE-PATH");
    const path = `scopes/${id}/findings/${items[0]!.fingerprint}`;
    expect(
      (
        await request(path, "PATCH", {
          reviewState: "needs-review",
          version: 0,
        })
      ).ok,
    ).toBe(true);
    expect(
      (await request(path, "PATCH", { reviewState: "dismissed", version: 0 }))
        .status,
    ).toBe(409);
    expect(await (await request(path + "/history")).text()).toContain(
      "needs-review",
    );
    const exported = await (
      await request(`snapshots/${snapshotId}/sarif`)
    ).text();
    expect(exported).not.toContain("SECRET-MARKER");
    expect(exported).toContain("full snapshot");
    expect(exported).not.toContain("PRIVATE-PATH");
    const replay = await upload(id, "round-trip", {
      ...sample,
      format: "sarif-2.1.0",
      log: JSON.parse(exported),
    });
    expect(replay.status).toBe(201);
    const roundTripId = (await replay.json<{ snapshotId: string }>())
      .snapshotId;
    const roundTrip = await (
      await request(`snapshots/${roundTripId}/findings`)
    ).json<{
      items: {
        fingerprint: string;
        uncertain: number;
        location: string;
        parameter: string;
      }[];
    }>();
    expect(roundTrip.items[0]).toMatchObject({
      uncertain: 1,
      location: "https://example.com/",
      parameter: "q",
    });
    expect(roundTrip.items[0]?.fingerprint).not.toBe(items[0]?.fingerprint);
    expect(
      JSON.stringify(
        (await db.prepare("SELECT * FROM imported_findings").all()).results,
      ),
    ).not.toMatch(/SECRET-MARKER|PRIVATE-PATH/);
  });
  it("V10 does not skip a surviving snapshot when the cursor row expires", async () => {
    const id = await root();
    for (const key of ["first", "second", "third"]) {
      expect((await upload(id, key)).status).toBe(201);
    }
    await db
      .prepare(
        "UPDATE snapshots SET importedAt='2026-01-01T00:00:00.000Z' WHERE scopeId=?",
      )
      .bind(id)
      .run();
    const list = `scopes/${id}/snapshots`;
    type Page = { items: { id: string }[]; nextCursor: string | null };
    const baseline = await (await request(list)).json<Page>();
    const first = await (await request(list + "?limit=1")).json<Page>();
    expect(first.items).toEqual(baseline.items.slice(0, 1));
    expect(first.nextCursor).toBeTruthy();
    await db
      .prepare("UPDATE snapshots SET expiresAt='2000-01-01' WHERE id=?")
      .bind(first.items[0]!.id)
      .run();
    const cursor = encodeURIComponent(first.nextCursor!);
    const next = await (
      await request(list + "?limit=2&cursor=" + cursor)
    ).json<Page>();
    expect(next.items).toEqual(baseline.items.slice(1));
    expect(next.nextCursor).toBeNull();
    expect((await request(list + "?cursor=invalid")).status).toBe(400);
  });
  it("rejects impossible calendar dates without publishing a snapshot", async () => {
    const id = await root();
    expect(
      (
        await upload(id, "invalid-date", {
          ...sample,
          observedAt: "2026-02-30T10:00:00Z",
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await upload(id, "valid-date", {
          ...sample,
          observedAt: "2024-02-29T23:59:59-02:00",
        })
      ).status,
    ).toBe(201);
    expect(
      await db.prepare("SELECT count(*) AS n FROM snapshots").first("n"),
    ).toBe(1);
  });
  it("V10 traverses 2000 records, no gaps; quota races do not charge replays", async () => {
    const id = await root(),
      records = Array.from({ length: 200 }, (_, i) => ({
        host: `h${i}.example.com`,
        value: `h${i}.example.com`,
        kind: "hostname",
      }));
    for (let n = 0; n < 9; n++) {
      expect((await upload(id, "set" + n, { ...sample, records })).ok).toBe(
        true,
      );
    }
    const race = await Promise.all([
      upload(id, "set9", { ...sample, records }),
      upload(id, "set10", { ...sample, records }),
    ]);
    expect(race.map((x) => x.status).sort()).toEqual([201, 429]);
    expect((await upload(id, "set0", { ...sample, records })).status).toBe(201);
    const { items } = await (
      await request(`scopes/${id}/snapshots`)
    ).json<{ items: { id: string }[] }>();
    expect(items).toHaveLength(10);
    let total = 0;
    for (const s of items) {
      const seen = new Set();
      let cursor = "";
      do {
        const page = await (
          await request(
            `snapshots/${s.id}/observations?cursor=${encodeURIComponent(cursor)}`.replace(
              /\?cursor=$/,
              "",
            ),
          )
        ).json<{ items: { ordinal: number }[]; nextCursor: string | null }>();
        page.items.forEach((x) => seen.add(x.ordinal));
        cursor = page.nextCursor ?? "";
      } while (cursor);
      expect(seen.size).toBe(200);
      total += seen.size;
    }
    expect(total).toBe(2000);
  }, 30000);
  async function expectReadiness(ready: boolean) {
    const response = await request("ready");
    expect.soft(response.status).toBe(ready ? 200 : 503);
    expect(await response.json()).toEqual({
      ready,
      revision: e.RELEASE_REVISION,
      schema: 6,
      retentionLag: !ready,
    });
  }
  it("V12 V18 requires both migration markers", async () => {
    for (const name of ["0005_inventory.sql", "0006_blue.sql"]) {
      const rename = db.prepare("UPDATE d1_migrations SET name=? WHERE name=?");
      await rename.bind("missing", name).run();
      try {
        expect((await request("ready")).status).toBe(503);
      } finally {
        await rename.bind(name, "missing").run();
      }
    }
    await expectReadiness(true);
  });
  it("V14 requires a known canonical root and fails closed on any malformed entry", async () => {
    const id = await root();
    const config = { ...e, AEGIS_ROOTS: "Bücher.com., Example.COM." };
    expect(rootAllowed(config, "xn--bcher-kva.com")).toBe(true);
    expect(rootAllowed(config, "Example.COM.")).toBe(false);
    expect(rootAllowed(config, "sub.example.com")).toBe(false);
    expect(await approvedScope(config, id)).toEqual({
      id,
      domain: "example.com",
    });
    await expect(approvedScope(config, "unknown")).rejects.toMatchObject({
      status: 404,
    });
    for (const AEGIS_ROOTS of [
      "",
      "example.net",
      "example.com,*.invalid",
      "example.com,",
    ])
      await expect(
        approvedScope({ ...e, AEGIS_ROOTS }, id),
      ).rejects.toMatchObject({ status: 403 });
  });
  it("V11 V16 V18 cascades changes but preserves audit and daily reservations across grant replacement", async () => {
    const id = await root(),
      at = new Date().toISOString(),
      until = expiry(at, 90);
    const reserve = db.prepare(
      `INSERT INTO rdap_checks(scopeId,day,grantId,at,expiresAt)
       VALUES(?1,substr(?2,1,10),?3,?2,?4)`,
    );
    await db.batch([
      db
        .prepare(
          `INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt,inventoryId,reportId,mappings)
           VALUES('review',?1,'blue','operator',?2,?3,'inventory','report','[]'),
                 ('registry',?1,'rdap','operator',?2,?3,NULL,NULL,NULL)`,
        )
        .bind(id, at, until),
      db
        .prepare(
          "INSERT INTO blue_changes VALUES('review',0,1,'open','ref-marker','operator',?)",
        )
        .bind(at),
      reserve.bind(id, at, "registry", until),
      db.prepare(
        "UPDATE rdap_checks SET outcome='ok',registeredAt='2001-01-01',registrationExpiresAt='2030-01-01'",
      ),
    ]);
    await expectReadiness(true);
    await expect(
      revokeGrant(db, id, "blue", "registry", "reviewer"),
    ).rejects.toMatchObject({ status: 409 });
    await expect(
      revokeGrant(db, "other", "rdap", "registry", "reviewer"),
    ).rejects.toMatchObject({ status: 409 });
    await revokeGrant(db, id, "rdap", "registry", "reviewer");
    await expect(
      revokeGrant(db, id, "rdap", "registry", "reviewer"),
    ).rejects.toMatchObject({ status: 409 });
    const audit = db.prepare("SELECT * FROM blue_audit ORDER BY id");
    const { results } = await audit.all();
    expect(results).toHaveLength(6);
    expect(results[4]).toMatchObject({
      action: "rdap-check",
      status: "ok",
    });
    expect(results[4]!.expiresAt).toBe(expiry(String(results[4]!.at), 180));
    expect(results[5]).toMatchObject({
      action: "rdap-revoked",
      actor: "reviewer",
    });
    expect(JSON.stringify(results)).not.toMatch(
      /ref-marker|2001-01-01|2030-01-01/,
    );
    await db.exec("UPDATE blue_grants SET expiresAt='2000-01-01'");
    await expect(
      revokeGrant(db, id, "blue", "review", "reviewer"),
    ).rejects.toMatchObject({ status: 409 });
    await expectReadiness(false);
    await purge(db);
    await expectReadiness(true);
    expect(await db.prepare("SELECT 1 FROM blue_changes").first()).toBeNull();
    expect((await audit.all()).results).toEqual(results);
    await db
      .prepare(
        `INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt)
         VALUES('replacement',?,'rdap','operator',?,?)`,
      )
      .bind(id, at, until)
      .run();
    await expect(
      reserve.bind(id, at, "replacement", until).run(),
    ).rejects.toThrow(/UNIQUE/);
    await db.exec("UPDATE rdap_checks SET expiresAt='2000-01-01'");
    await expectReadiness(false);
    await purge(db);
    await expectReadiness(true);
    expect(await db.prepare("SELECT 1 FROM rdap_checks").first()).toBeNull();
    expect((await audit.all()).results).toHaveLength(7);
  });
  it("V18 drains at most 50 changes before deleting an expired grant", async () => {
    const id = await root();
    await db
      .prepare(
        `INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt,inventoryId,reportId,mappings)
         VALUES('bulk',?,'blue','operator','2000-01-01','2000-04-01','inventory','report','[]')`,
      )
      .bind(id)
      .run();
    await db
      .prepare(
        `WITH RECURSIVE versions(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM versions WHERE n<120)
         INSERT INTO blue_changes(grantId,ordinal,version,state,evidenceRef,actor,at)
         SELECT 'bulk',0,n,'open','ref','operator',? FROM versions`,
      )
      .bind(new Date().toISOString())
      .run();
    const count = () =>
      db.prepare("SELECT count(*) AS n FROM blue_changes").first<number>("n");
    const grant = () =>
      db.prepare("SELECT id FROM blue_grants WHERE id='bulk'").first();
    await purge(db);
    expect(await count()).toBe(70);
    expect(await grant()).not.toBeNull();
    await expectReadiness(false);
    await purge(db);
    expect(await count()).toBe(20);
    await expectReadiness(false);
    await purge(db);
    expect(await count()).toBe(0);
    expect(await grant()).toBeNull();
    expect(
      await db.prepare("SELECT count(*) AS n FROM blue_audit").first<number>("n"),
    ).toBe(120);
    await expectReadiness(true);
  });
  it("V18 purges at most 50 parents per table and flags audit-only backlog", async () => {
    const id = await root();
    await db
      .prepare(
        `WITH RECURSIVE days(day) AS (
           VALUES('2000-01-01') UNION ALL SELECT date(day,'+1 day') FROM days WHERE day<'2000-02-20')
         INSERT INTO blue_grants(id,scopeId,kind,actor,at,expiresAt)
         SELECT day,?,'rdap','operator',day,date(day,'+1 day') FROM days`,
      )
      .bind(id)
      .run();
    await db.exec(
      "INSERT INTO rdap_checks(scopeId,day,grantId,at,expiresAt) SELECT scopeId,at,id,at,date(at,'+90 days') FROM blue_grants",
    );
    const pending = db.prepare(
      `SELECT (SELECT count(*) FROM blue_grants) AS grants,
              (SELECT count(*) FROM rdap_checks) AS checks,
              (SELECT count(*) FROM blue_audit) AS events`,
    );
    await purge(db);
    expect(await pending.first()).toEqual({ grants: 1, checks: 1, events: 52 });
    await expectReadiness(false);
    await purge(db);
    expect(await pending.first()).toEqual({ grants: 0, checks: 0, events: 2 });
    await expectReadiness(false);
    await purge(db);
    expect(await pending.first()).toEqual({ grants: 0, checks: 0, events: 0 });
    await expectReadiness(true);
  });
  it("V11 V12 fails readiness on expired snapshots without affecting liveness", async () => {
    const id = await root(),
      { snapshotId } = await (
        await upload(id, "aged")
      ).json<{ snapshotId: string }>();
    await expectReadiness(true);
    await db
      .prepare("UPDATE snapshots SET expiresAt='2000-01-01' WHERE id=?")
      .bind(snapshotId)
      .run();
    expect((await request("snapshots/" + snapshotId)).status).toBe(404);
    const health = await request("health");
    expect(health.status).toBe(200);
    expect(await health.json()).toEqual({ ok: true });
    await expectReadiness(false);
    await purge(db);
    await expectReadiness(true);
    expect(
      await db.prepare("SELECT count(*) AS n FROM observations").first("n"),
    ).toBe(0);
    expect(
      await db.prepare("SELECT count(*) AS n FROM inventory_events").first("n"),
    ).toBe(1);
  });
  it("V11 V12 fails readiness on expired events alone", async () => {
    const id = await root();
    expect((await upload(id, "event")).status).toBe(201);
    await expectReadiness(true);
    await db.exec("UPDATE inventory_events SET expiresAt='2000-01-01'");
    await expectReadiness(false);
    await purge(db);
    await expectReadiness(true);
    expect(
      await db.prepare("SELECT count(*) AS n FROM snapshots").first("n"),
    ).toBe(1);
  });
});

it("V10 workspace quota serializes different actors at the 50th commit", async () => {
  const id = await root();
  // Existing receipts from other principals consume 49 slots in the sliding window.
  const now = new Date().toISOString();
  await db.batch(
    Array.from({ length: 49 }, (_, i) =>
      db
        .prepare("INSERT INTO snapshots VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .bind(
          "seed" + i,
          id,
          "actor" + i,
          "k",
          "h",
          "aegis-observations-v1",
          "test",
          "r",
          now,
          now,
          "2999-01-01",
          0,
          0,
          "complete",
        ),
    ),
  );
  const race = await Promise.all([
    upload(id, "workspace1"),
    upload(id, "workspace2"),
  ]);
  expect(race.map((r) => r.status).sort()).toEqual([201, 429]);
});
it("V13 read-only fallback denies writes and never exposes legacy raw fields", async () => {
  const id = "0".repeat(32),
    now = new Date().toISOString();
  await db
    .prepare(
      "INSERT INTO scans(id,target,phase,status,created_at,updated_at,error) VALUES(?,?,?,?,?,?,?)",
    )
    .bind(
      id,
      "https://user:SECRET@example.com",
      "explore",
      "running",
      now,
      now,
      "SECRET",
    )
    .run();
  const result = await request("scans/" + id);
  expect(result.status).toBe(200);
  expect(await result.text()).not.toContain("SECRET");
  expect((await request("scans/" + id + "/retry", "POST")).status).toBe(410);
  const worker = (await import("../index")).default;
  const r = await worker.fetch(
    new Request(origin + "/api/scopes", {
      method: "POST",
      headers: { origin, cookie },
    }),
    { ...e, WRITES_DISABLED: "true" },
  );
  expect(r.status).toBe(503);
});
it("R6 timeoutRecorded derives only from exact pair; raw error withheld", async () => {
  const rows = [
    {
      id: "r6-timeout",
      target: "https://user:SECRET-TARGET@example.com",
      status: "failed",
      error: "timeout",
    },
    {
      id: "r6-cancelled",
      target: "https://user:SECRET-TARGET@example.com",
      status: "cancelled",
      error: "timeout",
    },
    {
      id: "r6-failed",
      target: "https://user:SECRET-TARGET@example.com",
      status: "failed",
      error: "SECRET-ERROR",
    },
  ];
  const now = new Date().toISOString();
  await db.batch(
    rows.map((row) =>
      db
        .prepare(
          "INSERT INTO scans(id,target,phase,status,created_at,updated_at,error) VALUES(?,?,?,?,?,?,?)",
        )
        .bind(row.id, row.target, "explore", row.status, now, now, row.error),
    ),
  );
  const listBody = await (await request("scans")).text();
  expect(listBody).not.toContain("SECRET");
  const { scans } = JSON.parse(listBody) as {
    scans: {
      id: string;
      status: string;
      timeoutRecorded: boolean;
    }[];
  };
  const ids = ["r6-timeout", "r6-cancelled", "r6-failed"];
  const filtered = scans.filter((s) => ids.includes(s.id));
  expect(
    ids.map((id) => filtered.find((s) => s.id === id)?.timeoutRecorded),
  ).toEqual([true, false, false]);
  const { scan: timeoutScan } = await (
    await request("scans/r6-timeout")
  ).json<{ scan: { timeoutRecorded: boolean } }>();
  expect(timeoutScan.timeoutRecorded).toBe(true);
  const { scan: failedScan } = await (
    await request("scans/r6-failed")
  ).json<{ scan: { timeoutRecorded: boolean } }>();
  expect(failedScan.timeoutRecorded).toBe(false);
});
