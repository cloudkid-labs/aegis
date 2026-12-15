import { describe, expect, it } from "vitest";
import {
  PSL_COMMIT,
  PSL_INCLUDES_PRIVATE,
  PSL_RULE_COUNT,
  PSL_SOURCE,
  PSL_VERSION,
  isPublicSuffix,
  parsePublicSuffixList,
  publicSuffixLabelCount,
} from "./public-suffix.mjs";

describe("vendored Public Suffix List snapshot", () => {
  it("loads a deterministic ICANN + PRIVATE snapshot with metadata", () => {
    expect(PSL_SOURCE).toBe("public_suffix_list.dat");
    expect(PSL_INCLUDES_PRIVATE).toBe(true);
    expect(PSL_RULE_COUNT).toBeGreaterThan(10000);
    expect(PSL_VERSION).toMatch(/^\d{4}-\d{2}-\d{2}_/);
    expect(PSL_COMMIT).toMatch(/^[0-9a-f]{40}$/);
  });

  it("rejects exact public suffixes and shared-hosting roots", () => {
    for (const domain of [
      "com.es",
      "co.no",
      "fly.dev",
      "onrender.com",
      "github.io",
      "pages.dev",
      "s3.amazonaws.com",
      "co.uk",
    ]) {
      expect(isPublicSuffix(domain), domain).toBe(true);
    }
    for (const domain of ["example.com", "example.co.uk", "www.github.io", "lab.example.test"]) {
      expect(isPublicSuffix(domain), domain).toBe(false);
    }
  });

  it("applies wildcard and exception rules per the PSL algorithm", () => {
    expect(isPublicSuffix("foo.ck")).toBe(true);
    expect(isPublicSuffix("a.b.ck")).toBe(false);
    expect(isPublicSuffix("www.ck")).toBe(false);
    expect(publicSuffixLabelCount("www.ck")).toBe(1);
    expect(isPublicSuffix("foo.kawasaki.jp")).toBe(true);
    expect(isPublicSuffix("city.kawasaki.jp")).toBe(false);
    expect(publicSuffixLabelCount("city.kawasaki.jp")).toBe(2);
  });

  it("parses a minimal list with wildcard/exception and fails closed on empty input", () => {
    const parsed = parsePublicSuffixList(
      "// VERSION: test\n// ===BEGIN ICANN DOMAINS===\ncom\n// ===END ICANN DOMAINS===\n// ===BEGIN PRIVATE DOMAINS===\n*.example\n!ok.example\n// ===END PRIVATE DOMAINS===\n",
    );
    expect(parsed.count).toBe(3);
    expect(parsed.hasIcann).toBe(true);
    expect(parsed.hasPrivate).toBe(true);
    expect(() => parsePublicSuffixList("// only comments\n")).toThrow(/no rules/i);
    expect(() => parsePublicSuffixList("")).toThrow(/empty/i);
  });
});
