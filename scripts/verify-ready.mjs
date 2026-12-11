// Operator invokes only against approved staging. No redirects and no credentials.
const [origin, revision] = process.argv.slice(2);
if (!origin || !/^[0-9a-f]{40}$/.test(revision || ""))
  throw Error(
    "Usage: node scripts/verify-ready.mjs HTTPS_STAGING_ORIGIN GIT_SHA",
  );
const url = new URL(origin);
if (url.protocol !== "https:" || url.origin !== origin)
  throw Error("Expected plain HTTPS origin");
const response = await fetch(new URL("/api/ready", url), {
  redirect: "error",
  signal: AbortSignal.timeout(10000),
});
if (response.status !== 200)
  throw Error(`Readiness unverified: HTTP ${response.status}`);
const r = await response.json();
if (
  r.revision !== revision ||
  r.ready !== true ||
  r.schema !== 5 ||
  r.retentionLag !== false
)
  throw Error("Readiness revision, schema or retention check failed");
console.log(`Verified ${revision} schema 5`);
