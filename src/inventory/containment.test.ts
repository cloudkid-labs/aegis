import { describe, expect, it } from "vitest";
import worker from "../index";
import type { Env } from "../env";
describe("V1 legacy containment", () => {
  for (const path of [
    "scans",
    "scans/abc/retry",
    "scans/abc/cancel",
    "executors/callback/abc",
  ])
    it(path, async () => {
      const noBindings = new Proxy({} as Env, {
        get() {
          throw Error("unexpected binding access");
        },
      });
      expect(
        (
          await worker.fetch(
            new Request(`https://aegis.test/api/${path}`, { method: "POST" }),
            noBindings,
          )
        ).status,
      ).toBe(410);
    });
});
