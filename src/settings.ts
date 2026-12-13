/**
 * Build-time display data for the verification compute provider.
 *
 * Pure projection over the existing configuration model in
 * ./config/execution-provider: the caller supplies a plain record and this
 * module returns plain, JSON-serialisable data for read-only display. It
 * performs no ambient reads of its own and imports nothing beyond the
 * configuration model.
 */
import {
  RESOURCE_CEILINGS,
  describeExecutionProvider,
  parseExecutionProviderConfig,
} from "./config/execution-provider";

/** Flat, serialisable summary shown (read-only) in the settings panel. */
export interface ExecutionProviderDisplay {
  readonly provider: "github-actions" | "agent37-container";
  readonly enabled: boolean;
  readonly label: string;
  readonly containerImage: string | null;
  readonly cpu: number;
  readonly memoryMb: number;
  readonly diskGb: number;
  readonly timeoutSeconds: number;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Resolves an env-like record into the flat display shape. Resolution is
 * fail-closed and delegated to the configuration model: an unknown provider
 * falls back to "github-actions", and "agent37-container" is enabled only
 * with an explicit enabled flag and a valid image reference. Resource values
 * may arrive nested under `resources` or as flat cpu/memoryMb/diskGb fields;
 * anything above the ceilings disables the provider.
 */
export function buildExecutionProviderDisplay(
  envLike: Record<string, unknown> | null | undefined,
): ExecutionProviderDisplay {
  const record: Record<string, unknown> = isRecord(envLike) ? { ...envLike } : {};

  if (
    record["resources"] === undefined &&
    (record["cpu"] !== undefined || record["memoryMb"] !== undefined || record["diskGb"] !== undefined)
  ) {
    record["resources"] = {
      cpu: record["cpu"] ?? RESOURCE_CEILINGS.cpu,
      memoryMb: record["memoryMb"] ?? RESOURCE_CEILINGS.memoryMb,
      diskGb: record["diskGb"] ?? RESOURCE_CEILINGS.diskGb,
    };
  }

  const described = describeExecutionProvider(parseExecutionProviderConfig(record));

  return {
    provider: described.provider,
    enabled: described.enabled,
    label: described.label,
    containerImage: described.containerImage,
    cpu: described.limits.cpu,
    memoryMb: described.limits.memoryMb,
    diskGb: described.limits.diskGb,
    timeoutSeconds: described.limits.timeoutSeconds,
  };
}
