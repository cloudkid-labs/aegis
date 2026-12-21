import { describe, expect, it } from "vitest";
import {
  classifyIp,
  inScope,
  isIpAllowed,
  normalizeTarget,
  safeText,
  sanitizeUrl,
  validateResolvedAddresses,
} from "./scope.mjs";

describe("blue team scope validation", () => {
  it("normalizes valid domains and accepts user-confirmed roots", () => {
    expect(normalizeTarget("Example.COM")).toBe("example.com");
    expect(normalizeTarget("lab.example.test")).toBe("lab.example.test");
    expect(normalizeTarget("docs.cloudkid.link")).toBe("docs.cloudkid.link");
    expect(normalizeTarget("example.co.uk")).toBe("example.co.uk");
    expect(normalizeTarget("www.ck")).toBe("www.ck");
    expect(normalizeTarget("city.kawasaki.jp")).toBe("city.kawasaki.jp");
    expect(normalizeTarget("münchen.example")).toBe("xn--mnchen-3ya.example");
  });

  it("rejects URLs, paths, credentials, wildcards, IPs, single labels and public suffixes", () => {
    const bad = [
      "",
      "   ",
      "https://example.com",
      "example.com/path",
      "example.com?x=1",
      "user:pass@example.com",
      "*.example.com",
      "127.0.0.1",
      "2130706433",
      "::1",
      "[::1]",
      "example.com:8080",
      "localhost",
      "singlelabel",
      "example..com",
      "exa mple.com",
      "co.uk",
      "com.au",
      "github.io",
      "s3.amazonaws.com",
      "workers.dev",
      "azurewebsites.net",
      "cloudfront.net",
      "com.es",
      "co.no",
      "fly.dev",
      "onrender.com",
      "wordpress.com",
      "foo.ck",
      "foo.kawasaki.jp",
      "exa\u200bmple.com",
    ];
    for (const value of bad) {
      expect(() => normalizeTarget(value), value).toThrow();
    }
  });

  it("matches exact root and dot-descendants only", () => {
    expect(inScope("lab.example.test", "lab.example.test")).toBe(true);
    expect(inScope("www.lab.example.test", "lab.example.test")).toBe(true);
    expect(inScope("WWW.LAB.EXAMPLE.TEST.", "lab.example.test")).toBe(true);
    expect(inScope("notlab.example.test", "lab.example.test")).toBe(false);
    expect(inScope("example.test", "lab.example.test")).toBe(false);
    expect(inScope("lab.example.test.evil.com", "lab.example.test")).toBe(false);
    expect(inScope("other.example.test", "lab.example.test")).toBe(false);
  });

  it("sanitizes URLs without credentials, query values or hash", () => {
    expect(
      sanitizeUrl("https://user:secret@Lab.Example.Test:8443/a/b?token=SYNTHETIC_SECRET#frag"),
    ).toBe("https://lab.example.test:8443/a/b");
    expect(sanitizeUrl("http://lab.example.test/", { root: "lab.example.test" })).toBe(
      "http://lab.example.test/",
    );
    expect(
      sanitizeUrl("http://other.example.test/path", { root: "lab.example.test" }),
    ).toBeNull();
    expect(sanitizeUrl("ftp://lab.example.test/file")).toBeNull();
    expect(sanitizeUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeUrl("not a url")).toBeNull();
  });

  it("strips control characters and bounds untrusted text", () => {
    expect(safeText("a\u0000b\nc\t\u202ed", 20)).toBe("a b c d");
    expect(safeText("x".repeat(50), 10)).toHaveLength(10);
  });
});

describe("blue team IP destination safety", () => {
  const alwaysBlocked = [
    "169.254.169.254",
    "169.254.170.2",
    "169.254.169.253",
    "100.100.100.200",
    "192.0.0.192",
    "::ffff:169.254.169.254",
    "::ffff:169.254.170.2",
    "::ffff:100.100.100.200",
    "::ffff:192.0.0.192",
    "fd00:ec2::254",
    "fe80::1",
    "ff02::1",
    "2001:db8::1",
    "::",
    "224.0.0.1",
    "255.255.255.255",
    "192.0.2.1",
    "198.51.100.10",
    "203.0.113.5",
    "100.64.0.1",
    "fd00:0ec2:0:0:0:0:0:254",
    "FD00:0EC2::0254",
    "::ffff:a9fe:a9fe",
    "fec0::1",
    "feff::1",
    "2001::1",
    "2001:10::1",
    "2001:20::1",
    "2002:c000:0201::1",
    "3fff::1",
    "3fff:0abc::1",
    "64:ff9b:1::1",
    "100::1",
    "5f00::1",
    "192.88.99.1",
    "192.31.196.1",
    "192.52.193.1",
    "192.175.48.1",
  ];

  it("blocks metadata, link-local, multicast, reserved and documentation ranges even with allowPrivate", () => {
    for (const ip of alwaysBlocked) {
      expect(isIpAllowed(ip, { allowPrivate: false }), ip).toBe(false);
      expect(isIpAllowed(ip, { allowPrivate: true }), ip).toBe(false);
      const info = classifyIp(ip);
      expect(info, ip).toBeTruthy();
      expect(info.alwaysBlocked, ip).toBe(true);
    }
    expect(classifyIp("169.254.169.254").metadata).toBe(true);
    expect(classifyIp("169.254.170.2").metadata).toBe(true);
    expect(classifyIp("100.100.100.200").metadata).toBe(true);
    expect(classifyIp("192.0.0.192").metadata).toBe(true);
    expect(classifyIp("fd00:ec2::254").metadata).toBe(true);
    expect(classifyIp("::ffff:169.254.169.254").metadata).toBe(true);
    expect(classifyIp("fd00:0ec2:0:0:0:0:0:254").metadata).toBe(true);
    expect(classifyIp("::ffff:a9fe:a9fe").metadata).toBe(true);
    expect(classifyIp("fec0::1").category).toBe("reserved");
    expect(classifyIp("2002:c000:0201::1").category).toBe("reserved");
    expect(classifyIp("3fff::1").category).toBe("documentation");
    expect(classifyIp("192.88.99.1").category).toBe("reserved");
  });

  it("blocks private, loopback and ULA by default and relaxes only those under allowPrivate", () => {
    const lab = ["10.1.2.3", "172.16.5.4", "192.168.1.10", "127.0.0.1", "::1", "fd12:3456::1", "fc00::1", "::ffff:127.0.0.1"];
    for (const ip of lab) {
      expect(isIpAllowed(ip, { allowPrivate: false }), ip).toBe(false);
      expect(isIpAllowed(ip, { allowPrivate: true }), ip).toBe(true);
    }
    expect(isIpAllowed("169.254.1.1", { allowPrivate: true })).toBe(false);
    expect(isIpAllowed("93.184.216.34", { allowPrivate: false })).toBe(true);
    expect(isIpAllowed("2606:2800:220:1:248:1893:25c8:1946", { allowPrivate: true })).toBe(true);
    expect(isIpAllowed("3fff:1000::1", { allowPrivate: false })).toBe(true);
    expect(isIpAllowed("not-an-ip", { allowPrivate: true })).toBe(false);
  });

  it("validates whole resolution sets and rejects mixed or blocked answers", () => {
    expect(validateResolvedAddresses([], { allowPrivate: true }).ok).toBe(false);
    expect(validateResolvedAddresses(["93.184.216.34", "127.0.0.1"], { allowPrivate: false })).toMatchObject({
      ok: false,
      reason: "blocked-address",
    });
    expect(validateResolvedAddresses(["93.184.216.34", "127.0.0.1"], { allowPrivate: true }).allowed).toEqual([
      "93.184.216.34",
      "127.0.0.1",
    ]);
    expect(validateResolvedAddresses(["bogus"]).reason).toBe("invalid-address");
  });

  it("caps allowed addresses per host at 4 but still checks safety of every answer", () => {
    const many = [
      "93.184.216.34",
      "93.184.216.35",
      "93.184.216.36",
      "93.184.216.37",
      "93.184.216.38",
      "93.184.216.39",
    ];
    const capped = validateResolvedAddresses(many);
    expect(capped.ok).toBe(true);
    expect(capped.allowed).toEqual(many.slice(0, 4));
    expect(capped.truncated).toBe(true);
    expect(capped.totalAllowed).toBe(6);
    const unsafeBeyondCap = validateResolvedAddresses([...many.slice(0, 5), "169.254.169.254"]);
    expect(unsafeBeyondCap).toMatchObject({ ok: false, reason: "blocked-address" });
  });
});
