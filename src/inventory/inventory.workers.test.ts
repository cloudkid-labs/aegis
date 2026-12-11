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
import { purge } from "./store";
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
    ["inventory_events", "snapshots", "scopes"].map((t) =>
      db.prepare(`DELETE FROM ${t}`),
    ),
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
  it("V11 V12 expires before purge, reports lag, leaves legacy rows alone", async () => {
    const id = await root(),
      { snapshotId } = await (
        await upload(id, "aged")
      ).json<{ snapshotId: string }>();
    await db
      .prepare("UPDATE snapshots SET expiresAt='2000-01-01' WHERE id=?")
      .bind(snapshotId)
      .run();
    expect((await request("snapshots/" + snapshotId)).status).toBe(404);
    expect(await (await request("ready")).text()).toContain(
      '"retentionLag":true',
    );
    await purge(db);
    expect(
      await db.prepare("SELECT count(*) AS n FROM observations").first("n"),
    ).toBe(0);
    expect(
      await db.prepare("SELECT count(*) AS n FROM inventory_events").first("n"),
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
