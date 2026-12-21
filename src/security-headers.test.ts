import { describe, expect, it } from "vitest";
import { withSecurityHeaders } from "./security-headers";

describe("withSecurityHeaders", () => {
  it("sets strict CSP and frame protection", () => {
    const res = withSecurityHeaders(new Response("ok"));
    const csp = res.headers.get("content-security-policy")!;
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("script-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
    expect(res.headers.get("referrer-policy")).toBe("strict-origin-when-cross-origin");
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });
  it("preserves body and status", async () => {
    const res = withSecurityHeaders(new Response("body", { status: 201 }));
    expect(res.status).toBe(201);
    expect(await res.text()).toBe("body");
  });
  it("sets the transport and isolation headers", () => {
    const res = withSecurityHeaders(new Response("ok"));
    expect(res.headers.get("strict-transport-security")).toBe("max-age=31536000; includeSubDomains");
    expect(res.headers.get("permissions-policy")).toBe("geolocation=(), camera=(), microphone=()");
    expect(res.headers.get("cross-origin-opener-policy")).toBe("same-origin");
  });
  it("does not touch cache-control or set-cookie", () => {
    const res = withSecurityHeaders(new Response("ok", {
      headers: { "cache-control": "private, no-store", "set-cookie": "a=b" },
    }));
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(res.headers.get("set-cookie")).toBe("a=b");
  });
});