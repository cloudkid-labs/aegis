import fs from "node:fs";
import { domainToASCII } from "node:url";

const LIST_URL = new URL("./public_suffix_list.dat", import.meta.url);
const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;

// Deterministic synchronous parser for the vendored Public Suffix List snapshot.
export function parsePublicSuffixList(text, { source = "inline" } = {}) {
  if (typeof text !== "string" || !text.trim()) {
    throw new Error("Public Suffix List snapshot is empty");
  }
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  let version = "";
  let commit = "";
  let hasIcann = false;
  let hasPrivate = false;
  const exact = new Set();
  const wildcard = new Set();
  const exception = new Set();
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line) continue;
    if (line.startsWith("//")) {
      const versionMatch = /^\/\/\s*VERSION:\s*(\S+)/.exec(line);
      if (versionMatch) version = versionMatch[1];
      const commitMatch = /^\/\/\s*COMMIT:\s*(\S+)/.exec(line);
      if (commitMatch) commit = commitMatch[1];
      if (line.includes("===BEGIN ICANN DOMAINS===")) hasIcann = true;
      if (line.includes("===BEGIN PRIVATE DOMAINS===")) hasPrivate = true;
      continue;
    }
    let kind = "exact";
    let body = line.toLowerCase();
    if (body.startsWith("!")) {
      kind = "exception";
      body = body.slice(1);
    } else if (body.startsWith("*.")) {
      kind = "wildcard";
      body = body.slice(2);
    } else if (body.includes("*")) {
      throw new Error(`Invalid wildcard PSL rule: ${line}`);
    }
    const ascii = domainToASCII(body);
    if (!ascii) throw new Error(`Invalid PSL rule: ${line}`);
    const labels = ascii.split(".");
    if (!labels.every((label) => LABEL_RE.test(label))) {
      throw new Error(`Invalid PSL rule: ${line}`);
    }
    if (kind === "exact") exact.add(ascii);
    else if (kind === "wildcard") wildcard.add(ascii);
    else exception.add(ascii);
  }
  const count = exact.size + wildcard.size + exception.size;
  if (!count) throw new Error("Public Suffix List snapshot has no rules");
  return { exact, wildcard, exception, version, commit, hasIcann, hasPrivate, source, count };
}

function loadSnapshot() {
  let text;
  try {
    text = fs.readFileSync(LIST_URL, "utf8");
  } catch (error) {
    throw new Error(
      `Failed to read vendored Public Suffix List snapshot (fail closed): ${error?.message || error}`,
    );
  }
  let parsed;
  try {
    parsed = parsePublicSuffixList(text, { source: "public_suffix_list.dat" });
  } catch (error) {
    throw new Error(
      `Failed to parse vendored Public Suffix List snapshot (fail closed): ${error?.message || error}`,
    );
  }
  if (!parsed.hasIcann || !parsed.hasPrivate) {
    throw new Error("Public Suffix List snapshot must include ICANN and PRIVATE sections");
  }
  return parsed;
}

const SNAPSHOT = loadSnapshot();

export const PSL_VERSION = SNAPSHOT.version;
export const PSL_COMMIT = SNAPSHOT.commit;
export const PSL_RULE_COUNT = SNAPSHOT.count;
export const PSL_SOURCE = SNAPSHOT.source;
export const PSL_INCLUDES_PRIVATE = SNAPSHOT.hasPrivate;

// Public Suffix List matching algorithm (longest rule, exception priority, default "*").
export function publicSuffixLabelCount(domain) {
  const labels = String(domain ?? "").trim().toLowerCase().replace(/\.$/, "").split(".");
  if (!labels.length || labels.some((label) => !label)) return 0;
  const n = labels.length;
  let exceptionMatch = 0;
  for (let k = n; k >= 1; k--) {
    const suffix = labels.slice(n - k).join(".");
    if (SNAPSHOT.exception.has(suffix)) {
      exceptionMatch = k;
      break;
    }
  }
  if (exceptionMatch > 0) return Math.max(1, exceptionMatch - 1);
  let best = 1;
  for (let k = 1; k <= n; k++) {
    const suffix = labels.slice(n - k).join(".");
    if (SNAPSHOT.exact.has(suffix)) best = Math.max(best, k);
    if (k >= 2) {
      const wildcardBase = labels.slice(n - k + 1).join(".");
      if (SNAPSHOT.wildcard.has(wildcardBase)) best = Math.max(best, k);
    }
  }
  return best;
}

export function isPublicSuffix(domain) {
  const labels = String(domain ?? "").trim().toLowerCase().replace(/\.$/, "").split(".");
  if (!labels.length || labels.some((label) => !label)) return false;
  return publicSuffixLabelCount(domain) >= labels.length;
}
