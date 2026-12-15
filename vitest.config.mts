import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

/**
 * Two projects, deliberately — same split as cloudkid-link's live-meetings
 * worker.
 *
 * "node" is the bulk: plain Node with hand-rolled fakes, fast.
 *
 * "workers" runs inside workerd via the real wrangler.jsonc, with the real
 * migrations applied to a local D1. The scan-store contract runs in BOTH
 * projects, so a fake that drifts from D1 is a red test rather than a new
 * de-facto spec.
 */
export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: "node",
          include: ["src/**/*.test.ts", "scripts/blue-team/**/*.test.mjs"],
          exclude: ["src/**/*.workers.test.ts"],
        },
      },
      {
        plugins: [
          cloudflareTest(async () => ({
            wrangler: { configPath: "./wrangler.jsonc" },
            miniflare: {
              outboundService: () => {
                throw new Error("Unmocked outbound fetch blocked in Worker tests");
              },
              bindings: {
                AEGIS_ROOTS: "example.com",
                RDAP_TERMS_APPROVED: "false",
                TEST_MIGRATIONS: await readD1Migrations("./migrations"),
                AEGIS_ORIGIN: "https://aegis.test",
                GOOGLE_CLIENT_ID: "test-client-id",
                GOOGLE_CLIENT_SECRET: "test-client-secret",
                AEGIS_ALLOWED_EMAILS: "operator@example.com",
              },
            },
          })),
        ],
        test: {
          name: "workers",
          include: ["src/**/*.workers.test.ts"],
          // The ASSETS binding in wrangler.jsonc resolves to the Astro build
          // in ./dist; build it once when a fresh clone has no output yet.
          globalSetup: ["./vitest.global-setup.mts"],
        },
      },
    ],
  },
});