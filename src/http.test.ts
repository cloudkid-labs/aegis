import { describe, expect, it } from "vitest";
import { json, jsonError } from "./http";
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
});