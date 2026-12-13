import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { buildExecutionProviderDisplay } from "./settings";

const VALID_IMAGE = "ghcr.io/cloudkid-labs/aegis:v1";

describe("buildExecutionProviderDisplay", () => {
  it("resolves the documented defaults when nothing is configured", () => {
    expect(buildExecutionProviderDisplay({})).toEqual({
      provider: "github-actions",
      enabled: true,
      label: "GitHub Actions",
      containerImage: null,
      cpu: 2,
      memoryMb: 4096,
      diskGb: 12,
      timeoutSeconds: 1800,
    });
  });

  it("falls back to github-actions for an unknown provider", () => {
    const display = buildExecutionProviderDisplay({ provider: "mystery-provider" });
    expect(display.provider).toBe("github-actions");
    expect(display.enabled).toBe(true);
    expect(display.label).toBe("GitHub Actions");
    expect(display.containerImage).toBeNull();
  });

  it("keeps agent37-container disabled without an explicit enable", () => {
    const display = buildExecutionProviderDisplay({
      provider: "agent37-container",
      containerImage: VALID_IMAGE,
    });
    expect(display.provider).toBe("agent37-container");
    expect(display.enabled).toBe(false);
    expect(display.containerImage).toBeNull();
  });

  it("enables agent37-container only with enabled true and a valid image", () => {
    const display = buildExecutionProviderDisplay({
      provider: "agent37-container",
      enabled: "true",
      containerImage: VALID_IMAGE,
    });
    expect(display.provider).toBe("agent37-container");
    expect(display.enabled).toBe(true);
    expect(display.label).toBe("Agent37 container");
    expect(display.containerImage).toBe(VALID_IMAGE);
  });

  it("disables agent37-container when the image is invalid", () => {
    for (const containerImage of ["GHCR.IO/Cloudkid-Labs/Aegis:V1", "bad image; rm -rf /", "-leading-dash:v1"]) {
      const display = buildExecutionProviderDisplay({
        provider: "agent37-container",
        enabled: "true",
        containerImage,
      });
      expect(display.enabled).toBe(false);
      expect(display.containerImage).toBeNull();
    }
  });

  it("accepts resources exactly at the ceilings", () => {
    const display = buildExecutionProviderDisplay({
      resources: { cpu: 2, memoryMb: 4096, diskGb: 12 },
    });
    expect(display.enabled).toBe(true);
    expect(display.cpu).toBe(2);
    expect(display.memoryMb).toBe(4096);
    expect(display.diskGb).toBe(12);
  });

  it("rejects resources above the ceilings and disables the provider", () => {
    for (const resources of [
      { cpu: 3, memoryMb: 4096, diskGb: 12 },
      { cpu: 2, memoryMb: 4097, diskGb: 12 },
      { cpu: 2, memoryMb: 4096, diskGb: 13 },
    ]) {
      const display = buildExecutionProviderDisplay({ resources });
      expect(display.enabled).toBe(false);
    }
  });

  it("accepts flat resource fields at exactly the ceilings", () => {
    const display = buildExecutionProviderDisplay({ cpu: 2, memoryMb: 4096, diskGb: 12 });
    expect(display.enabled).toBe(true);
    expect(display.cpu).toBe(2);
    expect(display.memoryMb).toBe(4096);
    expect(display.diskGb).toBe(12);
  });

  it("returns exactly the documented output shape", () => {
    expect(Object.keys(buildExecutionProviderDisplay({})).sort()).toEqual([
      "containerImage",
      "cpu",
      "diskGb",
      "enabled",
      "label",
      "memoryMb",
      "provider",
      "timeoutSeconds",
    ]);
  });

  it("survives a JSON round-trip unchanged", () => {
    const display = buildExecutionProviderDisplay({
      provider: "agent37-container",
      enabled: "true",
      containerImage: VALID_IMAGE,
      resources: { cpu: 1, memoryMb: 2048, diskGb: 6 },
      timeoutSeconds: 900,
    });
    expect(JSON.parse(JSON.stringify(display))).toEqual(display);
  });
});

describe("settings module source guards", () => {
  const source = readFileSync(new URL("./settings.ts", import.meta.url), "utf8");

  it("contains no network, process or shell primitives", () => {
    for (const forbidden of [
      "fetch",
      "XMLHttpRequest",
      "WebSocket",
      "child_process",
      "exec(",
      "spawn(",
      "docker",
      "process.env",
    ]) {
      expect(source).not.toContain(forbidden);
    }
  });

  it("does not import from execution or storage internals", () => {
    for (const forbidden of ["handlers/", "executors/", "scan-store", "scan-coordinator"]) {
      expect(source).not.toContain(forbidden);
    }
  });
});
