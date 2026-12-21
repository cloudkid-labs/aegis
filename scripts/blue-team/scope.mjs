import { isIP } from "node:net";
import { domainToASCII } from "node:url";
import { isPublicSuffix } from "./public-suffix.mjs";

// Small supplement for well-known shared-hosting names not present in the
// vendored PSL snapshot (e.g. wordpress.com). The full ICANN + PRIVATE PSL is
// loaded synchronously from ./public_suffix_list.dat and fails closed if unreadable.
const SHARED_HOSTING_SUPPLEMENT = new Set([
  "github.io", "gitlab.io", "pages.dev", "workers.dev", "netlify.app",
  "vercel.app", "herokuapp.com", "appspot.com", "blogspot.com",
  "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com", "wordpress.com",
]);

// Cloud metadata endpoints are matched by parsed bytes, never raw spelling, and
// are blocked even with allowPrivate (IPv4, IPv6 and IPv4-mapped equivalents).
const METADATA_IPV4_RAW = [
  "169.254.169.254",
  "169.254.170.2",
  "169.254.169.253",
  "100.100.100.200",
  "192.0.0.192",
];
const METADATA_IPV6_RAW = ["fd00:ec2::254"];

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const FORBIDDEN_UNICODE_RE = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;
export const MAX_ADDRESSES_PER_HOST = 4;

export function hasForbiddenUnicode(value) {
  return FORBIDDEN_UNICODE_RE.test(String(value ?? ""));
}

export function normalizeHost(value) {
  return String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
}

export function normalizeTarget(input) {
  if (typeof input !== "string") throw new Error("Target domain is required");
  let raw = input.trim();
  if (!raw) throw new Error("Target domain is required");
  if (raw.length > 254) throw new Error("Target domain is too long");
  if (/\s/.test(raw) || hasForbiddenUnicode(raw)) {
    throw new Error("Target must be a plain domain name");
  }
  if (/:\/\//.test(raw) || /[/?#@\\]/.test(raw)) {
    throw new Error("Target must be a domain name, not a URL, path or credential");
  }
  if (raw.includes("*")) throw new Error("Wildcard targets are not allowed");
  if (raw.includes(":") || raw.includes("[") || raw.includes("]")) {
    throw new Error("Ports and IP literals are not allowed as targets");
  }
  if (/^\d+(?:\.\d+){3}$/.test(raw)) {
    throw new Error("IP literal targets are not allowed");
  }
  if (raw.endsWith(".")) raw = raw.slice(0, -1);
  if (!raw) throw new Error("Target domain is required");
  if (/^\.|\.\.|\.$/.test(raw)) throw new Error("Target domain has an empty label");

  const ascii = domainToASCII(raw);
  if (!ascii) throw new Error("Target domain is not a valid IDNA name");
  const host = ascii.toLowerCase();
  if (host.length > 253) throw new Error("Target domain is too long");
  if (/\s/.test(host)) throw new Error("Target must be a plain domain name");
  const labels = host.split(".");
  if (labels.length < 2) {
    throw new Error("Target must be a multi-label domain, not a single label");
  }
  if (/^\d+$/.test(labels.at(-1))) {
    throw new Error("IP literal targets are not allowed");
  }
  if (!labels.every((label) => LABEL_RE.test(label))) {
    throw new Error("Target domain label is invalid");
  }
  if (isPublicSuffix(host) || SHARED_HOSTING_SUPPLEMENT.has(host)) {
    throw new Error("Public suffix or shared-hosting roots are not allowed as targets");
  }
  return host;
}

export function inScope(host, root) {
  const h = normalizeHost(host);
  const r = normalizeHost(root);
  if (!h || !r) return false;
  return h === r || h.endsWith("." + r);
}

export function isInScope(host, root) {
  return inScope(host, root);
}

// Keeps only scheme, host, non-default port and path. Never credentials, query or hash.
export function sanitizeUrl(value, { root } = {}) {
  let url;
  try {
    url = value instanceof URL ? new URL(value.href) : new URL(String(value));
  } catch {
    return null;
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") return null;
  const host = normalizeHost(url.hostname);
  if (!host) return null;
  if (root && !inScope(host, root)) return null;
  const port = url.port ? `:${url.port}` : "";
  const path = url.pathname && url.pathname.startsWith("/") ? url.pathname : "/";
  const clean = safeText(path, 2048) || "/";
  return `${url.protocol}//${host}${port}${clean}`;
}

export function safeText(value, maxLength = 200) {
  const cap = Number.isFinite(maxLength)
    ? Math.max(0, Math.min(4096, Math.floor(maxLength)))
    : 200;
  return String(value ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069]+/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, cap);
}

function ipv4Bytes(ip) {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) return null;
  const bytes = match.slice(1).map((part) => Number(part));
  if (bytes.some((byte) => byte > 255)) return null;
  return bytes;
}

function ipv6Bytes(ip) {
  let text = ip.toLowerCase();
  if (isIP(text) !== 6) return null;
  const lastColon = text.lastIndexOf(":");
  const lastPart = text.slice(lastColon + 1);
  if (lastPart.includes(".")) {
    const v4 = ipv4Bytes(lastPart);
    if (!v4) return null;
    const high = ((v4[0] << 8) | v4[1]).toString(16);
    const low = ((v4[2] << 8) | v4[3]).toString(16);
    text = text.slice(0, lastColon + 1) + high + ":" + low;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  let groups;
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    const missing = 8 - left.length - right.length;
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  } else {
    groups = text.split(":");
    if (groups.length !== 8) return null;
  }
  const bytes = [];
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    const number = parseInt(group, 16);
    bytes.push(number >> 8, number & 0xff);
  }
  return bytes.length === 16 ? bytes : null;
}

function bytesEqual(left, right) {
  return (
    Array.isArray(left) &&
    Array.isArray(right) &&
    left.length === right.length &&
    left.every((value, index) => value === right[index])
  );
}

const METADATA_IPV4 = METADATA_IPV4_RAW.map((ip) => ({ ip, bytes: ipv4Bytes(ip) }));
const METADATA_IPV6 = METADATA_IPV6_RAW.map((ip) => ({ ip, bytes: ipv6Bytes(ip) }));
if (
  METADATA_IPV4.some((entry) => !entry.bytes) ||
  METADATA_IPV6.some((entry) => !entry.bytes)
) {
  throw new Error("Internal metadata address table is invalid");
}

function isMetadataIpv4Bytes(bytes) {
  return METADATA_IPV4.some((entry) => bytesEqual(entry.bytes, bytes));
}

function isMetadataIpv6Bytes(bytes) {
  return METADATA_IPV6.some((entry) => bytesEqual(entry.bytes, bytes));
}

function classifyIpv4Bytes(bytes, ip) {
  const [a, b, c, d] = bytes;
  const base = {
    valid: true,
    address: ip,
    version: 4,
    ipv4: ip,
    mapped: false,
    metadata: false,
    relaxable: false,
    alwaysBlocked: false,
    broadcast: false,
  };
  if (isMetadataIpv4Bytes(bytes)) {
    return { ...base, category: "metadata", alwaysBlocked: true, metadata: true };
  }
  if (a === 0) return { ...base, category: "reserved", alwaysBlocked: true };
  if (a === 10) return { ...base, category: "private", relaxable: true };
  if (a === 100 && b >= 64 && b <= 127) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if (a === 127) return { ...base, category: "loopback", relaxable: true };
  if (a === 169 && b === 254) {
    const metadata = c === 169 && d === 254;
    return {
      ...base,
      category: "link-local",
      alwaysBlocked: true,
      metadata,
    };
  }
  if (a === 172 && b >= 16 && b <= 31) {
    return { ...base, category: "private", relaxable: true };
  }
  if (a === 192 && b === 168) {
    return { ...base, category: "private", relaxable: true };
  }
  if (a === 192 && b === 0 && c === 0) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if (a === 192 && b === 0 && c === 2) {
    return { ...base, category: "documentation", alwaysBlocked: true };
  }
  // Deprecated 6to4 relay anycast and other IANA special-purpose /24s.
  if (
    (a === 192 && b === 88 && c === 99) ||
    (a === 192 && b === 31 && c === 196) ||
    (a === 192 && b === 52 && c === 193) ||
    (a === 192 && b === 175 && c === 48)
  ) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if (a === 198 && (b === 18 || b === 19)) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if (a === 198 && b === 51 && c === 100) {
    return { ...base, category: "documentation", alwaysBlocked: true };
  }
  if (a === 203 && b === 0 && c === 113) {
    return { ...base, category: "documentation", alwaysBlocked: true };
  }
  if (a >= 224 && a <= 239) {
    return { ...base, category: "multicast", alwaysBlocked: true };
  }
  if (a >= 240) {
    return {
      ...base,
      category: "reserved",
      alwaysBlocked: true,
      broadcast: a === 255 && b === 255 && c === 255 && d === 255,
    };
  }
  return { ...base, category: "public" };
}

export function classifyIp(value) {
  const ip = String(value ?? "").trim().toLowerCase();
  if (!ip) return null;
  const version = isIP(ip);
  if (version === 4) {
    const bytes = ipv4Bytes(ip);
    if (!bytes) return null;
    return classifyIpv4Bytes(bytes, ip);
  }
  if (version !== 6) return null;
  const bytes = ipv6Bytes(ip);
  if (!bytes) return null;
  const base = {
    valid: true,
    address: ip,
    version: 6,
    ipv4: null,
    mapped: false,
    metadata: false,
    relaxable: false,
    alwaysBlocked: false,
    broadcast: false,
  };
  const allZero = bytes.every((byte) => byte === 0);
  const loopback = bytes.slice(0, 15).every((byte) => byte === 0) && bytes[15] === 1;
  if (allZero) return { ...base, category: "unspecified", alwaysBlocked: true };
  if (loopback) return { ...base, category: "loopback", relaxable: true };
  const mapped =
    bytes.slice(0, 10).every((byte) => byte === 0) &&
    bytes[10] === 0xff &&
    bytes[11] === 0xff;
  if (mapped) {
    const v4 = [bytes[12], bytes[13], bytes[14], bytes[15]];
    const dotted = v4.join(".");
    const info = classifyIpv4Bytes(v4, dotted);
    return {
      ...info,
      address: ip,
      version: 6,
      ipv4: dotted,
      mapped: true,
    };
  }
  // Metadata is matched on parsed bytes so non-canonical spellings cannot bypass.
  if (isMetadataIpv6Bytes(bytes)) {
    return { ...base, category: "metadata", alwaysBlocked: true, metadata: true };
  }
  // Deprecated IPv4-compatible ::/96.
  if (bytes.slice(0, 12).every((byte) => byte === 0)) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  // Well-known NAT64 64:ff9b::/96 and local-use NAT64 64:ff9b:1::/48.
  if (
    bytes[0] === 0x00 && bytes[1] === 0x64 && bytes[2] === 0xff && bytes[3] === 0x9b &&
    (bytes.slice(4, 12).every((byte) => byte === 0) ||
      (bytes[4] === 0x00 && bytes[5] === 0x01))
  ) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  // Discard-only 100::/64.
  if (
    bytes[0] === 0x01 && bytes[1] === 0x00 &&
    bytes.slice(2, 8).every((byte) => byte === 0)
  ) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  // 6to4 2002::/16 (can tunnel to private IPv4).
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  // 3fff::/20 documentation.
  if (bytes[0] === 0x3f && bytes[1] === 0xff && (bytes[2] & 0xf0) === 0x00) {
    return { ...base, category: "documentation", alwaysBlocked: true };
  }
  // 2001:db8::/32 documentation.
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x0d && bytes[3] === 0xb8) {
    return { ...base, category: "documentation", alwaysBlocked: true };
  }
  // 2001::/23 IETF protocol assignments: Teredo 2001::/32, benchmarking
  // 2001:2::/48, ORCHID 2001:10::/28 and ORCHIDv2 2001:20::/28.
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] <= 0x01) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  // SRv6 SIDs 5f00::/16.
  if (bytes[0] === 0x5f && bytes[1] === 0x00) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if ((bytes[0] & 0xfe) === 0xfc) {
    return { ...base, category: "unique-local", relaxable: true };
  }
  // Deprecated site-local fec0::/10.
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0xc0) {
    return { ...base, category: "reserved", alwaysBlocked: true };
  }
  if (bytes[0] === 0xfe && (bytes[1] & 0xc0) === 0x80) {
    return { ...base, category: "link-local", alwaysBlocked: true };
  }
  if (bytes[0] === 0xff) {
    return { ...base, category: "multicast", alwaysBlocked: true };
  }
  return { ...base, category: "public" };
}

export function isIpAllowed(value, { allowPrivate = false } = {}) {
  const info = classifyIp(value);
  if (!info) return false;
  if (info.alwaysBlocked) return false;
  if (info.relaxable) return allowPrivate === true;
  return true;
}

export function validateResolvedAddresses(
  addresses,
  { allowPrivate = false, maxAddresses = MAX_ADDRESSES_PER_HOST } = {},
) {
  const list = Array.isArray(addresses) ? addresses : [];
  if (!list.length) return { ok: false, reason: "no-addresses", allowed: [] };
  const cap = Math.max(
    1,
    Math.min(
      MAX_ADDRESSES_PER_HOST,
      Number.isInteger(maxAddresses) ? maxAddresses : MAX_ADDRESSES_PER_HOST,
    ),
  );
  const allowed = [];
  const seen = new Set();
  for (const raw of list) {
    const address = typeof raw === "string" ? raw.trim() : "";
    const info = classifyIp(address);
    if (!info) return { ok: false, reason: "invalid-address", allowed: [] };
    if (!isIpAllowed(address, { allowPrivate })) {
      return { ok: false, reason: "blocked-address", allowed: [], blocked: address };
    }
    const key = address.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      allowed.push(address);
    }
  }
  const truncated = allowed.length > cap;
  return { ok: true, allowed: allowed.slice(0, cap), truncated, totalAllowed: allowed.length };
}
