/**
 * Bindings and secrets, hand-written instead of generated so `tsc --noEmit`
 * works without running `wrangler types` first. `vitest.config.mts` injects
 * the secret values for the workers project; production reads them from
 * wrangler secrets (plain secrets, not Secrets Store, so `.dev.vars` feeds
 * `wrangler dev` too).
 */
export interface Env {
  AEGIS_DB: D1Database;
  ARTIFACTS: R2Bucket;
  ASSETS: Fetcher;
  SCAN_COORDINATOR: DurableObjectNamespace;
  AEGIS_ROOTS: string;
  RELEASE_REVISION: string;
  PURGE_APPROVED?: string;
  RDAP_TERMS_APPROVED?: string;
  WRITES_DISABLED?: string;
  AEGIS_ORIGIN: string;
  GOOGLE_CLIENT_ID: string;
  GOOGLE_CLIENT_SECRET: string;
  AEGIS_ALLOWED_EMAILS: string;
}