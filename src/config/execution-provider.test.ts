import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  AGENT37_PROVIDER,
  DEFAULT_EXECUTION_PROVIDER,
  DEFAULT_TIMEOUT_SECONDS,
  IMAGE_REASON_EMPTY,
  IMAGE_REASON_METACHARACTER,
  IMAGE_REASON_NOT_STRING,
  IMAGE_REASON_OPTION_LIKE,
  IMAGE_REASON_SHAPE,
  IMAGE_REASON_TOO_LONG,
  IMAGE_REASON_TRAVERSAL,
  IMAGE_REASON_UPPERCASE,
  IMAGE_REASON_WHITESPACE,
  MAX_CONTAINER_IMAGE_LENGTH,
  MAX_CPU,
  MAX_DISK_GB,
  MAX_MEMORY_MB,
  MAX_TIMEOUT_SECONDS,
  REASON_AGENT37_IMAGE_INVALID,
  REASON_AGENT37_IMAGE_MISSING,
  REASON_AGENT37_NOT_ENABLED,
  REASON_DEFAULT_PROVIDER,
  REASON_DISABLED_EXPLICIT,
  REASON_PROVIDER_SELECTED,
  REASON_RESOURCES_INVALID,
  REASON_TIMEOUT_INVALID,
  REASON_UNKNOWN_PROVIDER,
  RESOURCE_CEILINGS,
  clampResources,
  describeExecutionProvider,
  parseExecutionProviderConfig,
  validateContainerImage,
} from "./execution-provider";

const VALID_IMAGE = "ghcr.io/cloudkid-labs/aegis-verifier:1.2.3";
const VALID_DIGEST = "sha256:" + "a".repeat(64);
const VALID_RESOURCES = { cpu: 2, memoryMb: 4096, diskGb: 12 };

describe("parseExecutionProviderConfig — fail-closed provider resolution", () => {
  it("defaults to github-actions when nothing is supplied", () => {
    for (const input of [undefined, null, {}, "not-a-record", 42]) {
      const resolution = parseExecutionProviderConfig(input);
      expect(resolution.config.provider).toBe(DEFAULT_EXECUTION_PROVIDER);
      expect(resolution.config.provider).toBe("github-actions");
      expect(resolution.config.enabled).toBe(true);
      expect(resolution.reason).toBe(REASON_DEFAULT_PROVIDER);
      expect(resolution.requestedProvider).toBeNull();
      expect(resolution.config.containerImage).toBeUndefined();
    }
  });

  it("defaults to github-actions for an empty provider value", () => {
    for (const value of ["", "   "]) {
      const resolution = parseExecutionProviderConfig({ provider: value });
      expect(resolution.config.provider).toBe("github-actions");
      expect(resolution.config.enabled).toBe(true);
      expect(resolution.reason).toBe(REASON_DEFAULT_PROVIDER);
      expect(resolution.requestedProvider).toBeNull();
    }
  });

  it("falls back to github-actions for an unknown provider value", () => {
    for (const value of ["aws-lambda", "AGENT37-CONTAINER", "github_actions", "local"]) {
      const resolution = parseExecutionProviderConfig({ provider: value });
      expect(resolution.config.provider).toBe("github-actions");
      expect(resolution.config.enabled).toBe(true);
      expect(resolution.reason).toBe(REASON_UNKNOWN_PROVIDER);
      expect(resolution.requestedProvider).toBe(value);
    }
  });

  it("falls back to github-actions for a non-string provider value", () => {
    for (const value of [42, true, null, { name: "agent37-container" }, ["agent37-container"]]) {
      const resolution = parseExecutionProviderConfig({ provider: value });
      expect(resolution.config.provider).toBe("github-actions");
      expect(resolution.reason).toBe(REASON_UNKNOWN_PROVIDER);
      expect(resolution.requestedProvider).toBeNull();
    }
  });

  it("accepts an explicitly selected github-actions provider", () => {
    const resolution = parseExecutionProviderConfig({ provider: "github-actions" });
    expect(resolution.config.provider).toBe("github-actions");
    expect(resolution.config.enabled).toBe(true);
    expect(resolution.reason).toBe(REASON_PROVIDER_SELECTED);
  });
});

describe("parseExecutionProviderConfig — agent37-container gating", () => {
  it("keeps agent37-container disabled unless explicitly enabled", () => {
    for (const enabled of [undefined, false, "false", "1", "yes", "on", 1, 0, null, {}]) {
      const resolution = parseExecutionProviderConfig({
        provider: "agent37-container",
        enabled,
        containerImage: VALID_IMAGE,
        resources: VALID_RESOURCES,
      });
      expect(resolution.config.provider).toBe(AGENT37_PROVIDER);
      expect(resolution.config.enabled).toBe(false);
      expect(resolution.reason).toBe(REASON_AGENT37_NOT_ENABLED);
      expect(resolution.config.containerImage).toBeUndefined();
    }
  });

  it("enables agent37-container only with explicit true, a valid image and a valid ceiling", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: true,
      containerImage: VALID_IMAGE,
      resources: VALID_RESOURCES,
    });
    expect(resolution.config.provider).toBe("agent37-container");
    expect(resolution.config.enabled).toBe(true);
    expect(resolution.reason).toBe(REASON_PROVIDER_SELECTED);
    expect(resolution.config.containerImage).toBe(VALID_IMAGE);
    expect(resolution.config.resources).toEqual(RESOURCE_CEILINGS);
    expect(resolution.config.timeoutSeconds).toBe(DEFAULT_TIMEOUT_SECONDS);
    expect(resolution.config.label).toBe("Agent37 container");
  });

  it("accepts the string 'true' as an explicit enable", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: " true ",
      containerImage: VALID_IMAGE,
    });
    expect(resolution.config.enabled).toBe(true);
  });

  it("disables agent37-container when the image reference is missing", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: true,
      resources: VALID_RESOURCES,
    });
    expect(resolution.config.enabled).toBe(false);
    expect(resolution.reason).toBe(REASON_AGENT37_IMAGE_MISSING);
    expect(resolution.config.containerImage).toBeUndefined();
  });

  it("disables agent37-container when the image reference is invalid", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: true,
      containerImage: "Ghcr.io/Cloudkid/Aegis:1.0",
      resources: VALID_RESOURCES,
    });
    expect(resolution.config.enabled).toBe(false);
    expect(resolution.reason).toContain(REASON_AGENT37_IMAGE_INVALID);
    expect(resolution.reason).toContain(IMAGE_REASON_UPPERCASE);
    expect(resolution.config.containerImage).toBeUndefined();
  });
});

describe("parseExecutionProviderConfig — invalid ceilings, timeouts and labels", () => {
  it("disables the provider when the resource ceiling is above the documented maximum", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "github-actions",
      resources: { cpu: 3, memoryMb: 4096, diskGb: 12 },
    });
    expect(resolution.config.enabled).toBe(false);
    expect(resolution.reason).toContain(REASON_RESOURCES_INVALID);
    expect(resolution.reason).toContain("cpu");
    expect(resolution.config.resources).toEqual(RESOURCE_CEILINGS);
  });

  it("disables the provider when timeoutSeconds is out of range", () => {
    for (const timeoutSeconds of [MAX_TIMEOUT_SECONDS + 1, 0, -1, 1.5, "soon", Number.NaN]) {
      const resolution = parseExecutionProviderConfig({ provider: "github-actions", timeoutSeconds });
      expect(resolution.config.enabled).toBe(false);
      expect(resolution.reason).toBe(REASON_TIMEOUT_INVALID);
      expect(resolution.config.timeoutSeconds).toBe(DEFAULT_TIMEOUT_SECONDS);
    }
  });

  it("honours an explicit disable for github-actions", () => {
    for (const enabled of [false, "false", "0", "no", "off"]) {
      const resolution = parseExecutionProviderConfig({ provider: "github-actions", enabled });
      expect(resolution.config.enabled).toBe(false);
      expect(resolution.reason).toBe(REASON_DISABLED_EXPLICIT);
    }
  });

  it("accepts env-like string values", () => {
    const resolution = parseExecutionProviderConfig({
      provider: " agent37-container ",
      enabled: "true",
      containerImage: VALID_IMAGE,
      resources: { cpu: "2", memoryMb: "4096", diskGb: "12" },
      timeoutSeconds: "900",
      label: "  Agent37 verifier  ",
    });
    expect(resolution.config.provider).toBe("agent37-container");
    expect(resolution.config.enabled).toBe(true);
    expect(resolution.config.resources).toEqual({ cpu: 2, memoryMb: 4096, diskGb: 12 });
    expect(resolution.config.timeoutSeconds).toBe(900);
    expect(resolution.config.label).toBe("Agent37 verifier");
  });

  it("never lets an explicit disable be overridden by a valid image", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: false,
      containerImage: VALID_IMAGE,
      resources: VALID_RESOURCES,
    });
    expect(resolution.config.enabled).toBe(false);
    expect(resolution.config.containerImage).toBeUndefined();
  });
});

describe("validateContainerImage", () => {
  it("accepts strict lowercase references", () => {
    const accepted = [
      "alpine:3.20",
      "aegis",
      "ghcr.io/cloudkid-labs/aegis-verifier:1.2.3",
      "ghcr.io/cloudkid-labs/aegis-verifier",
      "localhost:5000/aegis:latest",
      "registry.example.com:5000/org/name",
      "ghcr.io/cloudkid-labs/aegis-verifier@" + VALID_DIGEST,
      "aegis@" + VALID_DIGEST,
    ];
    for (const reference of accepted) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(true);
      expect(result.reference, reference).toBe(reference);
      expect(result.reason, reference).toBe("");
    }
  });

  it("rejects shell metacharacters", () => {
    for (const reference of ["alpine:3.20;id", "alpine|id", "alpine$(id)", "alpine`id`", "alpine&&id", "alpine>out"]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reference, reference).toBeNull();
      expect(result.reason, reference).toBe(IMAGE_REASON_METACHARACTER);
    }
  });

  it("rejects whitespace", () => {
    for (const reference of ["alpine :3.20", "alpine\t3.20", "alpine\n", "alpine 3.20"]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reason, reference).toBe(IMAGE_REASON_WHITESPACE);
    }
  });

  it("rejects uppercase references", () => {
    for (const reference of ["Ghcr.io/Cloudkid/Aegis:1.0", "ALPINE:3.20", "aegis@" + "A".repeat(64)]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reason, reference).toBe(IMAGE_REASON_UPPERCASE);
    }
  });

  it("rejects path traversal", () => {
    for (const reference of ["../../etc/passwd", "ghcr.io/../../etc/passwd", "aegis/..", "aegis/./x"]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reason, reference).toBe(IMAGE_REASON_TRAVERSAL);
    }
  });

  it("rejects option-like values", () => {
    for (const reference of ["--privileged", "-v", "--rm", "-"]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reason, reference).toBe(IMAGE_REASON_OPTION_LIKE);
    }
  });

  it("rejects empty, over-long and non-string values", () => {
    expect(validateContainerImage("").reason).toBe(IMAGE_REASON_EMPTY);
    expect(validateContainerImage("a".repeat(MAX_CONTAINER_IMAGE_LENGTH + 1)).reason).toBe(IMAGE_REASON_TOO_LONG);
    for (const value of [undefined, null, 42, {}, []]) {
      const result = validateContainerImage(value);
      expect(result.ok).toBe(false);
      expect(result.reference).toBeNull();
      expect(result.reason).toBe(IMAGE_REASON_NOT_STRING);
    }
  });

  it("rejects malformed shapes", () => {
    for (const reference of [
      "/alpine",
      "alpine/",
      "alpine::3.20",
      "alpine:",
      "alpine@sha256:abc",
      "alpine@md5:" + "a".repeat(32),
      "alpine:3.20@" + VALID_DIGEST,
      "ghcr.io//aegis",
      "alpine:3.20:1",
      ".alpine",
      "alpine.",
    ]) {
      const result = validateContainerImage(reference);
      expect(result.ok, reference).toBe(false);
      expect(result.reason, reference).toBe(IMAGE_REASON_SHAPE);
    }
  });
});

describe("clampResources", () => {
  it("accepts the exact documented ceilings", () => {
    const result = clampResources({ cpu: MAX_CPU, memoryMb: MAX_MEMORY_MB, diskGb: MAX_DISK_GB });
    expect(result.ok).toBe(true);
    expect(result.resources).toEqual({ cpu: 2, memoryMb: 4096, diskGb: 12 });
  });

  it("accepts values below the ceilings", () => {
    const result = clampResources({ cpu: 1, memoryMb: 1024, diskGb: 4 });
    expect(result.ok).toBe(true);
    expect(result.resources).toEqual({ cpu: 1, memoryMb: 1024, diskGb: 4 });
  });

  it("accepts env-like digit strings", () => {
    const result = clampResources({ cpu: "2", memoryMb: "4096", diskGb: "12" });
    expect(result.ok).toBe(true);
    expect(result.resources).toEqual({ cpu: 2, memoryMb: 4096, diskGb: 12 });
  });

  it("rejects rather than truncates values above the ceilings", () => {
    const cases: Array<[Record<string, unknown>, string]> = [
      [{ cpu: 3, memoryMb: 4096, diskGb: 12 }, "cpu"],
      [{ cpu: 2, memoryMb: 4097, diskGb: 12 }, "memoryMb"],
      [{ cpu: 2, memoryMb: 4096, diskGb: 13 }, "diskGb"],
      [{ cpu: "3", memoryMb: "4096", diskGb: "12" }, "cpu"],
      [{ cpu: 64, memoryMb: 65536, diskGb: 512 }, "cpu"],
    ];
    for (const [input, field] of cases) {
      const result = clampResources(input);
      expect(result.ok, field).toBe(false);
      expect(result.resources, field).toBeNull();
      expect(result.reason, field).toContain(field);
    }
  });

  it("rejects non-integer, non-positive and non-numeric values", () => {
    for (const input of [
      { cpu: 1.5, memoryMb: 4096, diskGb: 12 },
      { cpu: 0, memoryMb: 4096, diskGb: 12 },
      { cpu: -2, memoryMb: 4096, diskGb: 12 },
      { cpu: Number.NaN, memoryMb: 4096, diskGb: 12 },
      { cpu: Number.POSITIVE_INFINITY, memoryMb: 4096, diskGb: 12 },
      { cpu: "2.5", memoryMb: 4096, diskGb: 12 },
      { cpu: "two", memoryMb: 4096, diskGb: 12 },
      { cpu: true, memoryMb: 4096, diskGb: 12 },
      { cpu: 2, memoryMb: 4096 },
      { cpu: 2, memoryMb: 4096, diskGb: null },
    ]) {
      const result = clampResources(input);
      expect(result.ok, JSON.stringify(input)).toBe(false);
      expect(result.resources, JSON.stringify(input)).toBeNull();
    }
  });

  it("rejects non-record input", () => {
    for (const input of [undefined, null, 42, "2/4096/12", [2, 4096, 12]]) {
      const result = clampResources(input);
      expect(result.ok).toBe(false);
      expect(result.resources).toBeNull();
    }
  });
});

describe("describeExecutionProvider", () => {
  it("returns a plain serialisable summary with provider, enabled, reason, ceilings and limits", () => {
    const resolution = parseExecutionProviderConfig({
      provider: "agent37-container",
      enabled: true,
      containerImage: VALID_IMAGE,
      resources: { cpu: 1, memoryMb: 2048, diskGb: 8 },
      timeoutSeconds: 900,
      label: "Agent37 verifier",
    });
    const description = describeExecutionProvider(resolution);

    expect(Object.keys(description).sort()).toEqual(
      ["ceilings", "containerImage", "enabled", "label", "limits", "provider", "reason"].sort(),
    );
    expect(description.provider).toBe("agent37-container");
    expect(description.enabled).toBe(true);
    expect(description.reason).toBe(REASON_PROVIDER_SELECTED);
    expect(description.label).toBe("Agent37 verifier");
    expect(description.containerImage).toBe(VALID_IMAGE);
    expect(description.limits).toEqual({ cpu: 1, memoryMb: 2048, diskGb: 8, timeoutSeconds: 900 });
    expect(description.ceilings).toEqual({ cpu: 2, memoryMb: 4096, diskGb: 12 });

    expect(JSON.parse(JSON.stringify(description))).toEqual(description);
  });

  it("carries the disabled reason and no image for an unenabled container provider", () => {
    const description = describeExecutionProvider(
      parseExecutionProviderConfig({ provider: "agent37-container" }),
    );
    expect(description.provider).toBe("agent37-container");
    expect(description.enabled).toBe(false);
    expect(description.reason).toBe(REASON_AGENT37_NOT_ENABLED);
    expect(description.containerImage).toBeNull();
  });

  it("contains no credential-like field", () => {
    const description = describeExecutionProvider(parseExecutionProviderConfig({}));
    const serialised = JSON.stringify(description);
    expect(Object.keys(description).join(",")).not.toMatch(/token|secret|password|credential|api[_-]?key|authorization|bearer|cookie/i);
    expect(serialised).not.toMatch(/token|secret|password|credential|api[_-]?key|authorization|bearer|cookie/i);
  });
});

describe("execution-provider module — static safety guard", () => {
  const FORBIDDEN_SOURCE_TOKENS: readonly string[] = [
    "fetch",
    "xmlhttprequest",
    "websocket",
    "child_process",
    "exec(",
    "spawn(",
    "docker",
    "process.env",
  ];

  it("contains no network, process, container-client or environment access", () => {
    const source = readFileSync(
      fileURLToPath(new URL("./execution-provider.ts", import.meta.url)),
      "utf8",
    ).toLowerCase();
    for (const token of FORBIDDEN_SOURCE_TOKENS) {
      expect(source, `module source must not contain "${token}"`).not.toContain(token);
    }
  });
});
