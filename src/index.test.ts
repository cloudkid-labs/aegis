import { describe, expect, it } from "vitest";
import worker from "./index";

const fakeAssets = { fetch: async () => new Response("404", { status: 404 }) };
const baseEnv = { ASSETS: fakeAssets, AEGIS_API_KEY: "test-key" } as unknown as Record<string, unknown>;

describe("routing", () => {
  it("GET /api/health returns 200 with JSON", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/health"), baseEnv as never);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true });
  });

  it("the retired /health path falls through to assets", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/health"), baseEnv as never);
    expect(res.status).toBe(404);
  });

  it("API requires auth", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/scans"), baseEnv as never);
    expect(res.status).toBe(401);
  });

  it("API with wrong key returns 401", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/scans", { headers: { authorization: "Bearer wrong" } }), baseEnv as never);
    expect(res.status).toBe(401);
  });

  it("sets security headers on all responses", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/health"), baseEnv as never);
    expect(res.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(res.headers.get("x-frame-options")).toBe("DENY");
  });

  it("unknown API paths answer JSON, never the static shell", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/nope"), baseEnv as never);
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type")).toContain("application/json");
    expect(await res.json()).toEqual({ error: "Not found" });
  });

  it("bare /api is an app route", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api"), baseEnv as never);
    expect(res.status).toBe(404);
    expect(res.headers.get("content-type")).toContain("application/json");
  });

  it("static paths reach ASSETS untouched", async () => {
    const asked: string[] = [];
    const env = {
      AEGIS_API_KEY: "test-key",
      ASSETS: {
        fetch: async (req: Request) => {
          asked.push(new URL(req.url).pathname);
          return new Response("<html>Aegis</html>", { status: 200, headers: { "content-type": "text/html" } });
        },
      },
    };
    const res = await worker.fetch(new Request("https://aegis.test/_astro/app.css"), env as never);
    expect(asked).toEqual(["/_astro/app.css"]);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe("<html>Aegis</html>");
    // Security headers are stamped on static responses too.
    expect(res.headers.get("x-content-type-options")).toBe("nosniff");
  });

  it("the allowlist is narrow: /health/ready is not an app route", async () => {
    const asked: string[] = [];
    const env = {
      AEGIS_API_KEY: "test-key",
      ASSETS: {
        fetch: async (req: Request) => {
          asked.push(new URL(req.url).pathname);
          return new Response("asset", { status: 200 });
        },
      },
    };
    const res = await worker.fetch(new Request("https://aegis.test/health/ready"), env as never);
    expect(asked).toEqual(["/health/ready"]);
    expect(await res.text()).toBe("asset");
  });
});

describe("response privacy", () => {
  const env = {
    ASSETS: fakeAssets,
    AEGIS_API_KEY: "test-key",
    AEGIS_ORIGIN: "https://aegis.test",
    GOOGLE_CLIENT_ID: "test-client-id",
    GOOGLE_CLIENT_SECRET: "test-client-secret",
    AEGIS_ALLOWED_EMAILS: "operator@example.com",
  } as unknown as Record<string, unknown>;

  it("marks a successful API response private and uncacheable", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/api/health"), env as never);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
  });

  it("marks an API error response private and uncacheable", async () => {
    for (const [path, status] of [["/api/scans", 401], ["/api/nope", 404]] as const) {
      const res = await worker.fetch(new Request(`https://aegis.test${path}`), env as never);
      expect(res.status).toBe(status);
      expect(res.headers.get("cache-control")).toBe("private, no-store");
    }
  });

  it("marks an auth redirect private and uncacheable without changing Location or Set-Cookie", async () => {
    const res = await worker.fetch(
      new Request("https://aegis.test/auth/google/start", { redirect: "manual" }),
      env as never,
    );
    expect(res.status).toBe(302);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(new URL(res.headers.get("location")!).origin).toBe("https://accounts.google.com");
    expect(res.headers.get("set-cookie")).toContain("__Host-aegis_oauth");
  });

  it("marks /auth/me private and uncacheable", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/auth/me"), env as never);
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
    expect(await res.json()).toEqual({ authenticated: false });
  });

  it("marks a refused logout private and uncacheable", async () => {
    const res = await worker.fetch(new Request("https://aegis.test/auth/logout"), env as never);
    expect(res.status).toBe(403);
    expect(res.headers.get("cache-control")).toBe("private, no-store");
  });

  it("leaves public static asset caching alone", async () => {
    const assetsEnv = {
      AEGIS_API_KEY: "test-key",
      ASSETS: {
        fetch: async () => new Response("body", {
          status: 200,
          headers: { "content-type": "text/css", "cache-control": "public, max-age=31536000, immutable" },
        }),
      },
    };
    const res = await worker.fetch(new Request("https://aegis.test/_astro/app.css"), assetsEnv as never);
    expect(res.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
  });

  it("stamps the transport headers on app and static responses", async () => {
    for (const path of ["/api/health", "/_astro/app.css"]) {
      const res = await worker.fetch(new Request(`https://aegis.test${path}`), env as never);
      expect(res.headers.get("strict-transport-security")).toBe("max-age=31536000; includeSubDomains");
      expect(res.headers.get("permissions-policy")).toBe("geolocation=(), camera=(), microphone=()");
      expect(res.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    }
  });
});