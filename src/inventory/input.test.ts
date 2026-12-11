import { describe, it, expect } from "vitest";
import { domain, project, readBody } from "./input";
const base = {
  format: "aegis-observations-v1",
  observedAt: "2026-12-11T10:01:12Z",
  source: { name: "ct", reference: "r01" },
};
const scope = { id: "scope", domain: "example.com" };
const post = (text: string, type = "application/json") =>
  new Request("https://aegis.test/", {
    method: "POST",
    headers: { "content-type": type },
    body: text,
  });
describe("V4 byte and shape limits", () => {
  it("counts UTF-8 chunks without a declared length before parsing", async () => {
    const chunks = [
      new TextEncoder().encode('{"s":"'),
      new TextEncoder().encode("é".repeat(5) + '"}'),
    ];
    const stream = new ReadableStream({
      start(c) {
        chunks.forEach((x) => c.enqueue(x));
        c.close();
      },
    });
    const req = new Request("https://aegis.test/", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: stream,
      duplex: "half",
    } as RequestInit);
    await expect(readBody(req, 15)).rejects.toMatchObject({ status: 413 });
    await expect(
      readBody(post("{}", "application/jsonp")),
    ).rejects.toMatchObject({ status: 415 });
    await expect(readBody(post("null"))).rejects.toMatchObject({ status: 400 });
  });
  it("rejects malformed envelope, timestamp, record count, credential-like reference and DNS names", async () => {
    for (const name of [
      "*.example.com",
      "127.0.0.1",
      "[::1]",
      "foo..example.com",
      "user@example.com",
      "https://example.com",
      "example.com/path",
    ])
      expect(() => domain(name)).toThrow();
    expect(domain("München.de.")).toBe("xn--mnchen-3ya.de");
    for (const p of [
      { observedAt: "2026-12-11" },
      { source: { name: "x", reference: "https://example.com" } },
      { records: [null] },
    ])
      await expect(
        project({ ...base, records: [], ...p }, scope, "1"),
      ).rejects.toThrow();
    await expect(
      project(
        {
          ...base,
          records: Array(201).fill({
            host: "example.com",
            kind: "hostname",
            value: "example.com",
          }),
        },
        scope,
        "1",
      ),
    ).rejects.toMatchObject({ status: 413 });
  });
  it("V6 separates unknown coverage and keeps stable entity IDs across snapshots", async () => {
    const records = ["www.example.com", "notexample.com"].map((host) => ({
      host,
      kind: "hostname",
      value: host,
    }));
    const a = await project({ ...base, records }, scope, "1"),
      b = await project({ ...base, records }, scope, "2");
    expect(a).toMatchObject({ accepted: 1, excluded: 1, status: "partial" });
    expect(a.observations).toEqual(b.observations);
    expect(
      (await project({ ...base, records: records.slice(1) }, scope, "3"))
        .status,
    ).toBe("unavailable");
  });
});
