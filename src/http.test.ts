import { describe, expect, it } from "vitest";
import { json, jsonError, withNoStore } from "./http";

describe("json helpers", () => {
  it("json sets status, content type and body", async () => {
    const res = json({ x: 1 }, 201);
    expect(res.status).toBe(201);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({ x: 1 });
  });

  it("json defaults to 200", () => {
    expect(json({}).status).toBe(200);
  });

  it("jsonError wraps the message", async () => {
    const res = jsonError("bad", 400);
    expect(res.status).toBe(400);
    expect(await res.json()).toEqual({ error: "bad" });
  });

  it("json marks every response private and uncacheable", () => {
    for (const res of [json({ ok: true }), json({ ok: true }, 201), jsonError("bad", 400)]) {
      expect(res.headers.get("cache-control")).toBe("private, no-store");
    }
  });
});

describe("withNoStore", () => {
  it("stamps private, no-store and preserves status, body and other headers", async () => {
    const res = withNoStore(new Response("payload", {
      status: 302,
      headers: { location: "/", "set-cookie": "a=b", "content-type": "text/plain" },
    }));
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe("/");
    expect(res.headers.get("set-cookie")).toBe("a=b");
    expect(res.headers.get("content-type")).toBe("text/plain");
    expect(await res.text()).toBe("payload");
  });

  it("leaves a null body null (redirects and 204s)", async () => {
    const res = withNoStore(new Response(null, { status: 302, headers: { location: "/" } }));
    expect(res.status).toBe(302);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(res.body).toBeNull();
  });

  it("overrides an existing cache-control", () => {
    const res = withNoStore(new Response("x", { headers: { "cache-control": "public, max-age=60" } }));
    expect(res.headers.get("cache-control")).toBe("private, no-store");
  });

  it("keeps every Set-Cookie value, not just the first", () => {
    const headers = new Headers();
    headers.append("set-cookie", "a=1; Path=/; HttpOnly");
    headers.append("set-cookie", "b=2; Path=/; HttpOnly");
    const res = withNoStore(new Response(null, { status: 302, headers }));
    // `get` joins repeated values; both cookies must survive the re-wrap.
    const joined = res.headers.get("set-cookie") ?? "";
    expect(joined).toContain("a=1; Path=/; HttpOnly");
    expect(joined).toContain("b=2; Path=/; HttpOnly");
  });
});
