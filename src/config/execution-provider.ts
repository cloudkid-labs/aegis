/**
 * Verification compute provider configuration.
 *
 * This module is configuration modelling only. It describes WHERE Aegis
 * verification and maintenance jobs (static build, type check, unit tests,
 * browser regression) are intended to run, and it validates the shape of that
 * description. It never dispatches, schedules or enqueues anything, never
 * contacts a remote service, and never reads a credential or an ambient
 * environment. All values arrive as an argument supplied by the caller.
 *
 * Resolution is fail-closed: anything unrecognised, missing or invalid
 * resolves to the default provider ("github-actions") or to a disabled
 * provider with a stated reason.
 */

/** Compute provider that runs verification and maintenance jobs. */
export type ExecutionProvider = "github-actions" | "agent37-container";

/** Resource ceiling for a verification job, in whole units. */
export interface ResourceCeiling {
  readonly cpu: number;
  readonly memoryMb: number;
  readonly diskGb: number;
}

/** Resolved, fully validated provider configuration. */
export interface ExecutionProviderConfig {
  readonly provider: ExecutionProvider;
  readonly enabled: boolean;
  readonly containerImage?: string;
  readonly resources: ResourceCeiling;
  readonly timeoutSeconds: number;
  readonly label: string;
}

/** Outcome of parsing an unknown, env-like record. */
export interface ExecutionProviderResolution {
  readonly config: ExecutionProviderConfig;
  readonly reason: string;
  readonly requestedProvider: string | null;
}

/** Outcome of validating a container image reference. */
export interface ContainerImageValidation {
  readonly ok: boolean;
  readonly reference: string | null;
  readonly reason: string;
}

/** Outcome of validating a resource ceiling. */
export interface ResourceClampResult {
  readonly ok: boolean;
  readonly resources: ResourceCeiling | null;
  readonly reason: string;
}

/** Read-only summary of the resolved configuration. */
export interface ExecutionProviderDescription {
  readonly provider: ExecutionProvider;
  readonly enabled: boolean;
  readonly reason: string;
  readonly label: string;
  readonly containerImage: string | null;
  readonly limits: ResourceCeiling & { readonly timeoutSeconds: number };
  readonly ceilings: ResourceCeiling;
}

/** Provider used when nothing valid is configured. */
export const DEFAULT_EXECUTION_PROVIDER: ExecutionProvider = "github-actions";

/** Opt-in container provider. */
export const AGENT37_PROVIDER: ExecutionProvider = "agent37-container";

/** Maximum CPU count for a verification job. */
export const MAX_CPU: number = 2;

/** Maximum memory, in megabytes, for a verification job. */
export const MAX_MEMORY_MB: number = 4096;

/** Maximum disk, in gigabytes, for a verification job. */
export const MAX_DISK_GB: number = 12;

/** Maximum accepted job timeout, in seconds. */
export const MAX_TIMEOUT_SECONDS: number = 3600;

/** Timeout applied when none is supplied, in seconds. */
export const DEFAULT_TIMEOUT_SECONDS: number = 1800;

/** Longest accepted container image reference. */
export const MAX_CONTAINER_IMAGE_LENGTH: number = 255;

/** Longest accepted display label. */
export const MAX_LABEL_LENGTH: number = 80;

/** Documented ceiling for the verification instance size. */
export const RESOURCE_CEILINGS: ResourceCeiling = Object.freeze({
  cpu: MAX_CPU,
  memoryMb: MAX_MEMORY_MB,
  diskGb: MAX_DISK_GB,
});

/** Reason: nothing was configured, so the default provider applies. */
export const REASON_DEFAULT_PROVIDER: string =
  "no provider configured; defaulting to github-actions";

/** Reason: the requested provider is not a known provider. */
export const REASON_UNKNOWN_PROVIDER: string =
  "unknown provider requested; falling back to github-actions";

/** Reason: the requested provider resolved and is enabled. */
export const REASON_PROVIDER_SELECTED: string = "provider selected and enabled";

/** Reason: configuration explicitly turned the provider off. */
export const REASON_DISABLED_EXPLICIT: string = "provider disabled by configuration";

/** Reason: the container provider was not explicitly enabled. */
export const REASON_AGENT37_NOT_ENABLED: string =
  "agent37-container requires an explicit enabled=true; provider disabled";

/** Reason: the container provider had no image reference. */
export const REASON_AGENT37_IMAGE_MISSING: string =
  "agent37-container requires a container image reference; provider disabled";

/** Reason: the container provider's image reference was rejected. */
export const REASON_AGENT37_IMAGE_INVALID: string =
  "agent37-container container image reference rejected; provider disabled";

/** Reason: the requested resource ceiling was rejected. */
export const REASON_RESOURCES_INVALID: string = "resource ceiling rejected; provider disabled";

/** Reason: the requested timeout was rejected. */
export const REASON_TIMEOUT_INVALID: string = "timeoutSeconds out of range; provider disabled";

/** Image rejection: reference was not a string. */
export const IMAGE_REASON_NOT_STRING: string = "image reference must be a string";

/** Image rejection: reference was empty. */
export const IMAGE_REASON_EMPTY: string = "image reference is empty";

/** Image rejection: reference exceeded the length limit. */
export const IMAGE_REASON_TOO_LONG: string = "image reference is longer than 255 characters";

/** Image rejection: reference contained whitespace. */
export const IMAGE_REASON_WHITESPACE: string = "image reference contains whitespace";

/** Image rejection: reference contained a shell metacharacter. */
export const IMAGE_REASON_METACHARACTER: string = "image reference contains a shell metacharacter";

/** Image rejection: reference contained a path traversal segment. */
export const IMAGE_REASON_TRAVERSAL: string = "image reference contains a path traversal segment";

/** Image rejection: reference contained an uppercase character. */
export const IMAGE_REASON_UPPERCASE: string = "image reference must be lowercase";

/** Image rejection: reference looked like a command-line option. */
export const IMAGE_REASON_OPTION_LIKE: string = "image reference looks like a command-line option";

/** Image rejection: reference did not match the allowed pattern. */
export const IMAGE_REASON_SHAPE: string = "image reference does not match the allowed pattern";

const NAME_COMPONENT: RegExp = /^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$/;
const TAG_PATTERN: RegExp = /^[a-z0-9_][a-z0-9._-]{0,127}$/;
const DIGEST_PATTERN: RegExp = /^sha256:[0-9a-f]{64}$/;
const REGISTRY_HOST_PATTERN: RegExp =
  /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*(?::[0-9]{1,5})?$/;
const DIGITS_PATTERN: RegExp = /^[0-9]+$/;
const WHITESPACE_PATTERN: RegExp = /\s/;
const METACHARACTER_PATTERN: RegExp = /[;&|`$(){}<>\\"'*?!~#%^=+,\[\]]/;
const UPPERCASE_PATTERN: RegExp = /[A-Z]/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function toProvider(value: string | null): ExecutionProvider | null {
  if (value === DEFAULT_EXECUTION_PROVIDER || value === AGENT37_PROVIDER) {
    return value;
  }
  return null;
}

function readEnabled(value: unknown): "true" | "false" | "unset" {
  if (value === undefined) {
    return "unset";
  }
  if (value === true) {
    return "true";
  }
  if (value === false) {
    return "false";
  }
  if (typeof value === "string") {
    const normalised: string = value.trim().toLowerCase();
    if (normalised === "true") {
      return "true";
    }
    if (normalised === "") {
      return "unset";
    }
  }
  return "false";
}

function readWholeNumber(value: unknown): number | null {
  if (typeof value === "number") {
    return Number.isInteger(value) ? value : null;
  }
  if (typeof value === "string") {
    const trimmed: string = value.trim();
    if (!DIGITS_PATTERN.test(trimmed)) {
      return null;
    }
    const parsed: number = Number.parseInt(trimmed, 10);
    return Number.isSafeInteger(parsed) ? parsed : null;
  }
  return null;
}

function readTimeout(value: unknown): number | null {
  if (value === undefined) {
    return DEFAULT_TIMEOUT_SECONDS;
  }
  const parsed: number | null = readWholeNumber(value);
  if (parsed === null || parsed < 1 || parsed > MAX_TIMEOUT_SECONDS) {
    return null;
  }
  return parsed;
}

function resolveLabel(value: unknown, provider: ExecutionProvider): string {
  const fallback: string =
    provider === AGENT37_PROVIDER ? "Agent37 container" : "GitHub Actions";
  if (typeof value !== "string") {
    return fallback;
  }
  const cleaned: string = value.replace(/\s+/g, " ").trim();
  if (cleaned.length === 0) {
    return fallback;
  }
  if (cleaned.length > MAX_LABEL_LENGTH) {
    return cleaned.slice(0, MAX_LABEL_LENGTH).trim();
  }
  return cleaned;
}

function hasPathTraversal(reference: string): boolean {
  if (reference.includes("..")) {
    return true;
  }
  return reference.split("/").some((segment: string) => segment === "." || segment === "..");
}

function parseReferenceShape(reference: string): string | null {
  let remainder: string = reference;
  let digest: string | null = null;

  const atIndex: number = reference.indexOf("@");
  if (atIndex >= 0) {
    digest = reference.slice(atIndex + 1);
    remainder = reference.slice(0, atIndex);
    if (remainder.length === 0 || !DIGEST_PATTERN.test(digest)) {
      return null;
    }
  }

  const segments: readonly string[] = remainder.split("/");
  let registry: string | null = null;
  let pathSegments: readonly string[] = segments;

  if (segments.length > 1) {
    const first: string = segments[0];
    if (first === "localhost" || first.includes(".") || first.includes(":")) {
      registry = first;
      pathSegments = segments.slice(1);
    }
  }

  if (registry !== null && !REGISTRY_HOST_PATTERN.test(registry)) {
    return null;
  }
  if (pathSegments.length === 0) {
    return null;
  }

  const lastIndex: number = pathSegments.length - 1;
  const lastSegment: string = pathSegments[lastIndex];
  const colonIndex: number = lastSegment.indexOf(":");
  let lastName: string = lastSegment;
  let tag: string | null = null;
  if (colonIndex >= 0) {
    lastName = lastSegment.slice(0, colonIndex);
    tag = lastSegment.slice(colonIndex + 1);
  }

  if (digest !== null && tag !== null) {
    return null;
  }
  if (tag !== null && !TAG_PATTERN.test(tag)) {
    return null;
  }

  for (let index = 0; index < pathSegments.length; index += 1) {
    const candidate: string = index === lastIndex ? lastName : pathSegments[index];
    if (!NAME_COMPONENT.test(candidate)) {
      return null;
    }
  }

  return reference;
}

/**
 * Validates a container image reference against a strict lowercase pattern:
 * optional registry host (with optional port), a path of lowercase name
 * components, and an optional `:tag` or `@sha256:` digest of 64 hex
 * characters. Rejects whitespace, shell metacharacters, uppercase characters,
 * path traversal and option-like values.
 */
export function validateContainerImage(value: unknown): ContainerImageValidation {
  if (typeof value !== "string") {
    return { ok: false, reference: null, reason: IMAGE_REASON_NOT_STRING };
  }
  if (value.length === 0) {
    return { ok: false, reference: null, reason: IMAGE_REASON_EMPTY };
  }
  if (value.length > MAX_CONTAINER_IMAGE_LENGTH) {
    return { ok: false, reference: null, reason: IMAGE_REASON_TOO_LONG };
  }
  if (WHITESPACE_PATTERN.test(value)) {
    return { ok: false, reference: null, reason: IMAGE_REASON_WHITESPACE };
  }
  if (METACHARACTER_PATTERN.test(value)) {
    return { ok: false, reference: null, reason: IMAGE_REASON_METACHARACTER };
  }
  if (hasPathTraversal(value)) {
    return { ok: false, reference: null, reason: IMAGE_REASON_TRAVERSAL };
  }
  if (UPPERCASE_PATTERN.test(value)) {
    return { ok: false, reference: null, reason: IMAGE_REASON_UPPERCASE };
  }
  if (value.startsWith("-")) {
    return { ok: false, reference: null, reason: IMAGE_REASON_OPTION_LIKE };
  }

  const parsed: string | null = parseReferenceShape(value);
  if (parsed === null) {
    return { ok: false, reference: null, reason: IMAGE_REASON_SHAPE };
  }
  return { ok: true, reference: parsed, reason: "" };
}

/**
 * Validates a resource ceiling against the documented maximums. Values above a
 * ceiling are rejected outright rather than silently truncated.
 */
export function clampResources(input: unknown): ResourceClampResult {
  if (!isRecord(input)) {
    return { ok: false, resources: null, reason: "resource ceiling must be an object" };
  }

  const fields: ReadonlyArray<{ readonly key: string; readonly max: number }> = [
    { key: "cpu", max: MAX_CPU },
    { key: "memoryMb", max: MAX_MEMORY_MB },
    { key: "diskGb", max: MAX_DISK_GB },
  ];

  const resolved: Record<string, number> = {};
  for (const field of fields) {
    const parsed: number | null = readWholeNumber(input[field.key]);
    if (parsed === null) {
      return {
        ok: false,
        resources: null,
        reason: `resource ceiling "${field.key}" must be a whole number`,
      };
    }
    if (parsed < 1) {
      return {
        ok: false,
        resources: null,
        reason: `resource ceiling "${field.key}" must be at least 1`,
      };
    }
    if (parsed > field.max) {
      return {
        ok: false,
        resources: null,
        reason: `resource ceiling "${field.key}" exceeds the maximum of ${field.max}`,
      };
    }
    resolved[field.key] = parsed;
  }

  return {
    ok: true,
    resources: { cpu: resolved["cpu"], memoryMb: resolved["memoryMb"], diskGb: resolved["diskGb"] },
    reason: "",
  };
}

/**
 * Resolves an unknown, env-like record into a validated configuration.
 * Fail-closed: an unknown or missing provider falls back to
 * "github-actions"; "agent37-container" resolves to disabled unless it is
 * explicitly enabled with a valid image reference, resource ceiling and
 * timeout.
 */
export function parseExecutionProviderConfig(input: unknown): ExecutionProviderResolution {
  const record: Record<string, unknown> = isRecord(input) ? input : {};

  const rawProvider: unknown = record["provider"];
  const requestedProvider: string | null =
    typeof rawProvider === "string" && rawProvider.trim().length > 0
      ? rawProvider.trim()
      : null;
  const knownProvider: ExecutionProvider | null = toProvider(requestedProvider);
  const provider: ExecutionProvider = knownProvider ?? DEFAULT_EXECUTION_PROVIDER;

  // Absent or blank means "not configured"; anything else that is not a known
  // provider string — including a non-string value — means "unknown".
  const isUnconfigured: boolean =
    rawProvider === undefined ||
    (typeof rawProvider === "string" && rawProvider.trim().length === 0);

  let reason: string = REASON_PROVIDER_SELECTED;
  if (isUnconfigured) {
    reason = REASON_DEFAULT_PROVIDER;
  } else if (knownProvider === null) {
    reason = REASON_UNKNOWN_PROVIDER;
  }

  const enabledState: "true" | "false" | "unset" = readEnabled(record["enabled"]);

  let enabled: boolean = false;
  let containerImage: string | undefined;

  if (provider === AGENT37_PROVIDER) {
    if (enabledState !== "true") {
      reason = REASON_AGENT37_NOT_ENABLED;
    } else {
      const rawImage: unknown = record["containerImage"];
      if (rawImage === undefined || rawImage === null) {
        reason = REASON_AGENT37_IMAGE_MISSING;
      } else {
        const image: ContainerImageValidation = validateContainerImage(rawImage);
        if (image.ok && image.reference !== null) {
          enabled = true;
          containerImage = image.reference;
        } else {
          reason = `${REASON_AGENT37_IMAGE_INVALID} (${image.reason})`;
        }
      }
    }
  } else {
    enabled = enabledState !== "false";
    if (!enabled) {
      reason = REASON_DISABLED_EXPLICIT;
    }
  }

  const rawResources: unknown = record["resources"];
  let resources: ResourceCeiling = RESOURCE_CEILINGS;
  if (rawResources !== undefined) {
    const clamped: ResourceClampResult = clampResources(rawResources);
    if (clamped.ok && clamped.resources !== null) {
      resources = clamped.resources;
    } else if (enabled) {
      enabled = false;
      containerImage = undefined;
      reason = `${REASON_RESOURCES_INVALID} (${clamped.reason})`;
    }
  }

  const timeoutSeconds: number | null = readTimeout(record["timeoutSeconds"]);
  if (timeoutSeconds === null) {
    if (enabled) {
      enabled = false;
      containerImage = undefined;
    }
    reason = REASON_TIMEOUT_INVALID;
  }

  if (!enabled) {
    containerImage = undefined;
  }

  const config: ExecutionProviderConfig =
    containerImage === undefined
      ? {
          provider,
          enabled,
          resources,
          timeoutSeconds: timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS,
          label: resolveLabel(record["label"], provider),
        }
      : {
          provider,
          enabled,
          containerImage,
          resources,
          timeoutSeconds: timeoutSeconds ?? DEFAULT_TIMEOUT_SECONDS,
          label: resolveLabel(record["label"], provider),
        };

  return { config, reason, requestedProvider };
}

/**
 * Produces a plain, serialisable summary of a resolved configuration for
 * read-only display in a settings panel. It carries no credential-shaped
 * field.
 */
export function describeExecutionProvider(
  resolution: ExecutionProviderResolution,
): ExecutionProviderDescription {
  const config: ExecutionProviderConfig = resolution.config;
  return {
    provider: config.provider,
    enabled: config.enabled,
    reason: resolution.reason,
    label: config.label,
    containerImage: config.containerImage ?? null,
    limits: {
      cpu: config.resources.cpu,
      memoryMb: config.resources.memoryMb,
      diskGb: config.resources.diskGb,
      timeoutSeconds: config.timeoutSeconds,
    },
    ceilings: { cpu: MAX_CPU, memoryMb: MAX_MEMORY_MB, diskGb: MAX_DISK_GB },
  };
}
