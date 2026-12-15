import { describe, expect, it } from "vitest";
import { project } from "../inventory/input";
import { parseNativeReport } from "./native-reports";

const base = {
  sourceRef: "r01",
  observedAt: "2026-12-11T10:00:00Z",
  scopeDomain: "example.com",
};
const scope = { id: "scope", domain: base.scopeDomain };
const jsonl = (rows: unknown[]) =>
  rows.map((r) => JSON.stringify(r)).join("\n") + "\n";
const parse = (producer: string, text: string) =>
  parseNativeReport({ producer, text, ...base });

describe("R2 hostname claims and DNS classes", () => {
  it("V6 projects independent ordinals for one asset, with partial coverage and local sources", async () => {
    const host = "www.example.com";
    const r = parse(
      "subfinder",
      jsonl([
        { host, source: "crtsh" },
        { host: "off.example.org", source: "SECRET-SOURCE" },
        { host: "WWW.example.com.", source: "other" },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.claims).toEqual([
      { producer: "subfinder", record: 1, host, source: "crtsh" },
      { producer: "subfinder", record: 3, host, source: "other" },
    ]);
    expect(r.envelope).toEqual({
      format: "aegis-observations-v1",
      source: { name: "subfinder", reference: "r01" },
      observedAt: "2026-12-11T10:00:00.000Z",
      records: [
        { kind: "hostname", host, value: host },
        { kind: "hostname", host: "off.example.org", value: "off.example.org" },
        { kind: "hostname", host, value: host },
      ],
    });
    const data = await project(r.envelope!, scope, "snapshot");
    expect(data).toMatchObject({ accepted: 2, excluded: 1, status: "partial" });
    const [first] = data.observations;
    expect(first.host).toBe(host);
    expect([...data.observations.entries()]).toEqual([[0, first], [1, first]]);
    expect(JSON.stringify(data)).not.toMatch(/off\.example\.org|crtsh|other|SECRET/);
  });

  it("counts IPv6-only, CNAME-only adds no address, address-less retained", () => {
    const r = parse(
      "dnsx",
      jsonl([
        { host: "v6.example.com", aaaa: ["2001:db8::1"] },
        { host: "alias.example.com", cname: ["target.example.com"] },
        { host: "plain.example.com" },
        { host: "both.example.com", a: ["192.0.2.1"], aaaa: ["2001:db8::2"] },
        { host: "v4.example.com", a: ["192.0.2.2"] },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.dns).toEqual({
      ipv4Only: 1,
      ipv6Only: 1,
      both: 1,
      noAddress: 2,
      distinctHosts: 5,
    });
    expect(r.claims.map((c) => c.host)).toContain("plain.example.com");
    expect(r.claims).toHaveLength(5);
  });

  it("retains only safe explicitly supplied subfinder source IDs locally", () => {
    const r = parse("subfinder", jsonl([
      { host: "one.example.com", source: "crtsh" },
      { host: "two.example.com" },
      { host: "three.example.com", source: "https://SECRET-URL" },
      { host: "four.example.com", source: 7 },
      { host: "five.example.com", source: "SECRET:credential" },
    ]));
    expect(r.defects).toEqual([]);
    expect(r.claims.map((c) => c.source)).toEqual(["crtsh", null, null, null, null]);
    expect(JSON.stringify(r)).not.toMatch(/SECRET|https:\/\//);
    expect(JSON.stringify(r.envelope)).not.toContain("crtsh");
  });

  it("V6 accepts only genuine IP literals of the stated family", () => {
    const valid = parse("dnsx", jsonl([
      { host: "v4.example.com", a: ["192.0.2.1", "0.0.0.0", "255.255.255.255"] },
      { host: "v6.example.com", aaaa: ["2001:db8::1", "::", "::ffff:192.0.2.1"] },
      { host: "both.example.com", a: ["127.0.0.1"], aaaa: ["2001:db8:0:1:2:3:4:5"] },
    ]));
    expect(valid.defects).toEqual([]);
    expect(valid.dns).toEqual({ ipv4Only: 1, ipv6Only: 1, both: 1, noAddress: 0, distinctHosts: 3 });
    for (const [key, address] of [
      ["a", "not-ipv4"], ["a", "256.0.0.1"], ["a", "01.2.3.4"],
      ["a", "127.1"], ["a", "::1"], ["aaaa", "not-ipv6"],
      ["aaaa", "192.0.2.1"], ["aaaa", "::1%zone"], ["aaaa", "[::1]"],
      ["aaaa", "2001:db8::1::2"], ["aaaa", "::ffff:192.168.001.1"],
    ]) {
      const r = parse("dnsx", jsonl([
        { host: "valid.example.com", a: ["192.0.2.1"] },
        { host: "bad.example.com", [key]: [address] },
      ]));
      expect(r.envelope).toBeNull();
      expect(r.defects).toEqual([{ record: 2, message: "Invalid address fields" }]);
      expect(r.claims).toEqual([]);
      expect(r.dns).toEqual({ ipv4Only: 0, ipv6Only: 0, both: 0, noAddress: 0, distinctHosts: 0 });
    }
  });

  it("counts off-root valid hosts as excluded, not defects", () => {
    const r = parse(
      "subfinder",
      jsonl([
        { host: "www.example.com" },
        { host: "other.org" },
        { host: "notexample.com" },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.submitted).toBe(3);
    expect(r.excluded).toBe(2);
    expect(r.claims).toEqual([
      { producer: "subfinder", record: 1, host: "www.example.com", source: null },
    ]);
    expect(r.envelope).toMatchObject({
      records: [
        { host: "www.example.com" },
        { host: "other.org" },
        { host: "notexample.com" },
      ],
    });
  });

  it("all-excluded subfinder/dnsx yield no envelope, not an empty publish", () => {
    const sub = parse("subfinder", jsonl([{ host: "other.org" }]));
    expect(sub.envelope).toBeNull();
    expect(sub.excluded).toBe(1);
    expect(sub.claims).toEqual([]);
    expect(sub.defects).toEqual([
      { record: 0, message: "No supported in-scope records" },
    ]);
    const dns = parse(
      "dnsx",
      jsonl([{ host: "other.org", a: ["192.0.2.1"] }]),
    );
    expect(dns.envelope).toBeNull();
    expect(dns.excluded).toBe(1);
    expect(dns.dns.distinctHosts).toBe(0);
    expect(dns.defects).toEqual([
      { record: 0, message: "No supported in-scope records" },
    ]);
    const nuc = parse(
      "nuclei",
      jsonl([
        {
          "template-id": "x-rule",
          "matched-at": "https://other.org/",
          info: { severity: "low" },
        },
      ]),
    );
    expect(nuc.envelope).toBeNull();
    expect(nuc.findings).toEqual([]);
    expect(nuc.defects).toEqual([
      { record: 0, message: "No supported in-scope records" },
    ]);
  });

  it("accepts a JSON array for subfinder/dnsx/httpx", () => {
    const r = parse("dnsx", JSON.stringify([{ host: "a.example.com", a: [] }]));
    expect(r.defects).toEqual([]);
    expect(r.dns.noAddress).toBe(1);
  });
});

describe("R5 atomic rejection", () => {
  it("malformed middle line and internal blank line null the envelope", () => {
    const bad = parse(
      "subfinder",
      '{"host":"a.example.com"}\n{bad\n{"host":"b.example.com"}\n',
    );
    expect(bad.envelope).toBeNull();
    expect(bad.defects).toEqual([
      { record: 2, message: "Malformed JSON" },
    ]);
    expect(bad.submitted).toBe(3);
    expect(bad.claims).toEqual([]);
    expect(bad.http).toEqual([]);
    expect(bad.findings).toEqual([]);
    const blank = parse(
      "subfinder",
      '{"host":"a.example.com"}\n\n{"host":"b.example.com"}\n',
    );
    expect(blank.envelope).toBeNull();
    expect(blank.defects).toEqual([{ record: 2, message: "Blank line" }]);
  });

  it(">200 submitted and oversize inputs yield envelope null", () => {
    const many = parse(
      "subfinder",
      jsonl(Array.from({ length: 201 }, () => ({ host: "www.example.com" }))),
    );
    expect(many.submitted).toBe(201);
    expect(many.claims).toEqual([]);
    expect(many.envelope).toBeNull();
    expect(many.defects.map((d) => d.message)).toContain("Too many records");
    const big = parse("subfinder", "x".repeat(262145));
    expect(big.envelope).toBeNull();
    expect(big.submitted).toBe(0);
    expect(big.defects).toEqual([
      { record: 0, message: "Report exceeds 256 KiB" },
    ]);
  });

  it("bounds each format before parsing records or building previews", () => {
    const rows = Array.from({ length: 201 }, () => ({ host: "a.example.com" }));
    const arr = parse("subfinder", JSON.stringify(rows));
    const lines = parse("subfinder", jsonl(rows));
    const zap = parse("zap-full", JSON.stringify({ site: [{ alerts: [{
      pluginid: "rule", riskdesc: "Low",
      instances: Array.from({ length: 201 }, () => ({ uri: "https://www.example.com/" })),
    }] }] }));
    for (const r of [arr, lines, zap]) {
      expect(r.envelope).toBeNull();
      expect(r.submitted).toBe(201);
      expect(r.defects).toEqual([{ record: 0, message: "Too many records" }]);
      expect(r.claims).toEqual([]);
      expect(r.http).toEqual([]);
      expect(r.findings).toEqual([]);
      expect(r.dns.distinctHosts).toBe(0);
    }
    const malformedAfterValid = parse("zap-baseline", JSON.stringify({ site: [
      { alerts: [{ pluginid: "id", riskdesc: "Low", instances: [{ uri: "https://a.example.com/" }] }] },
      { alerts: "SECRET-INVALID" },
    ] }));
    expect(malformedAfterValid.defects).toEqual([{ record: 0, message: "Invalid ZAP site" }]);
    expect(malformedAfterValid.findings).toEqual([]);
    expect(malformedAfterValid.uncertainRule).toBe(0);
    expect(JSON.stringify(malformedAfterValid)).not.toContain("SECRET");
  });

  it("rejects bad producer metadata and invalid hosts/IP literals", () => {
    const badTs = parseNativeReport({
      producer: "subfinder",
      text: jsonl([{ host: "www.example.com" }]),
      ...base,
      observedAt: "2026-12-11",
    });
    expect(badTs.envelope).toBeNull();
    for (const host of ["127.0.0.1", "*.example.com", "example", "a..example.com"]) {
      const r = parse("subfinder", jsonl([{ host }]));
      expect(r.envelope).toBeNull();
      expect(r.defects).toEqual([{ record: 1, message: "Invalid host" }]);
    }
  });
});

describe("R3 HTTP observations stay local", () => {
  it("httpx missing status/tech vs explicit empty; title and query never retained", () => {
    const r = parse(
      "httpx",
      jsonl([
        {
          url: "https://www.example.com/a?token=SECRET-QUERY-001#frag",
          title: "SECRET-TITLE-001",
        },
        { url: "https://www.example.com/b", status_code: 201, tech: [] },
        {
          url: "https://user:SECRET-PASS-001@www.example.com/c",
          status_code: 200,
          tech: ["nginx"],
        },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.http[0]).toMatchObject({
      location: "https://www.example.com/a",
      status: null,
      techState: "missing",
      tech: [],
    });
    expect(r.http[1]).toMatchObject({
      location: "https://www.example.com/b",
      status: 201,
      techState: "empty",
    });
    expect(r.http[2]).toMatchObject({
      location: "https://www.example.com/c",
      status: 200,
      techState: "present",
      tech: ["nginx"],
    });
    const everything = JSON.stringify(r);
    for (const s of ["SECRET-QUERY-001", "SECRET-TITLE-001", "SECRET-PASS-001"])
      expect(everything).not.toContain(s);
    expect(JSON.stringify(r.envelope)).not.toContain("nginx");
  });

  it("httpx fallback accepts DNS names only, never paths, URLs, ports or credentials", () => {
    const ok = parse("httpx", jsonl([{ host: "WWW.example.com.", status_code: 201 }]));
    expect(ok.defects).toEqual([]);
    expect(ok.http[0].location).toBe("https://www.example.com/");
    for (const host of ["www.example.com/path", "https://www.example.com", "www.example.com:443", "user@www.example.com", "www.example.com?SECRET=1", "www.example.com#SECRET"]) {
      const r = parse("httpx", jsonl([{ host }]));
      expect(r.envelope).toBeNull();
      expect(r.defects).toEqual([{ record: 1, message: "Invalid URL" }]);
      expect(r.http).toEqual([]);
      expect(r.claims).toEqual([]);
      expect(JSON.stringify(r)).not.toContain("SECRET");
    }
  });

  it("katana status comes only from response.status_code, root ignored", () => {
    const r = parse(
      "katana",
      jsonl([
        {
          request: { endpoint: "https://www.example.com/x?debug=SECRET-Q-002" },
          response: { status_code: 301 },
          status_code: 999,
        },
        { endpoint: "https://www.example.com/y" },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.http[0]).toMatchObject({
      location: "https://www.example.com/x",
      status: 301,
    });
    expect(r.http[1]).toMatchObject({ status: null, techState: "missing" });
    expect(JSON.stringify(r)).not.toContain("SECRET-Q-002");
  });
});

describe("R4/R5 findings projections", () => {
  it.each(["nuclei", "zap-baseline", "zap-full"])(
    "V6/V7 %s projects excluded occurrences without URL or proof", async (producer) => {
      const urls = [
        "https://www.example.com/a?token=SECRET-QUERY-A",
        "https://user:SECRET-PASSWORD@off.example.org/private?token=SECRET-OFF",
        "https://www.example.com/b?token=SECRET-QUERY-B",
      ];
      const text = producer === "nuclei"
        ? jsonl(urls.map((url) => ({
            "template-id": "missing-header", "matched-at": url,
            info: { severity: "low", description: "SECRET-DESCRIPTION" },
            request: "SECRET-PROOF", response: "SECRET-RESPONSE",
          })))
        : JSON.stringify({ site: [{ alerts: [{
            pluginid: "10015", riskdesc: "Low", desc: "SECRET-DESCRIPTION",
            instances: urls.map((uri) => ({ uri, evidence: "SECRET-PROOF" })),
          }] }] });
      const r = parse(producer, text);
      expect(r.defects).toEqual([]);
      expect(r.submitted).toBe(3);
      expect(r.excluded).toBe(1);
      expect(r.findings.map((f) => f.record)).toEqual([1, 3]);
      const envelope = r.envelope as { log: { runs: { results: Record<string, unknown>[] }[] } };
      expect(envelope.log.runs[0].results).toHaveLength(3);
      expect(envelope.log.runs[0].results[1]).toEqual({
        message: { text: "Imported observation; not independently verified." },
      });
      expect(JSON.stringify(r)).not.toMatch(/SECRET|off\.example\.org|private/);
      const data = await project(r.envelope!, scope, "snapshot");
      expect(data).toMatchObject({ accepted: 2, excluded: 1, status: "partial" });
      expect(data.findings.map((f) => f.location)).toEqual([
        "https://www.example.com/", "https://www.example.com/",
      ]);
      expect(data.findings.map((f) => [f.parameter, f.uncertain])).toEqual([
        [null, true], [null, true],
      ]);
      expect([...data.findings.entries()].map(([ordinal]) => ordinal)).toEqual([0, 1]);
      expect(data.findings[0].fingerprint).not.toBe(data.findings[1].fingerprint);
      expect(JSON.stringify(data)).not.toMatch(/SECRET|off\.example\.org|private/);
    },
  );

  it("ZAP two in-scope instances count twice, off-root excluded, pluginid rule", () => {
    const zap = {
      site: [
        {
          alerts: [
            {
              pluginid: "10015",
              alert: "SECRET-TITLE-002",
              riskdesc: "High (High)",
              desc: "SECRET-DESC-002",
              solution: "SECRET-SOL-002",
              instances: [
                {
                  uri: "https://www.example.com/a?token=SECRET-Q-002",
                  param: "q",
                  attack: "SECRET-ATTACK-002",
                  evidence: "SECRET-EVID-002",
                },
                { uri: "https://www.example.com/b", param: "" },
              ],
            },
            {
              alert: "Title Never A Rule SECRET-TITLE-002",
              riskdesc: "Low",
              instances: [
                { uri: "https://www.example.com/c" },
                { uri: "https://off.example.org/d" },
              ],
            },
          ],
        },
      ],
    };
    const r = parse("zap-baseline", JSON.stringify(zap));
    expect(r.defects).toEqual([]);
    expect(r.submitted).toBe(4);
    expect(r.excluded).toBe(1);
    expect(r.findings).toHaveLength(3);
    expect(r.findings[0]).toMatchObject({
      producer: "zap-baseline",
      ruleId: "10015",
      location: "https://www.example.com/a",
      parameter: "q",
      severity: "error",
      record: 1,
    });
    expect(r.findings[2].ruleId).toBeNull();
    expect(JSON.stringify(r.envelope)).not.toContain("off.example.org");
    expect(r.uncertainRule).toBe(1);
    expect(r.envelope).toMatchObject({
      format: "sarif-2.1.0",
      source: { name: "zap-baseline", reference: "r01" },
      log: { version: "2.1.0", runs: [{ tool: { driver: { name: "zap-baseline" } } }] },
    });
    const env = JSON.stringify(r.envelope);
    expect(env).toContain("https://www.example.com/a?q");
    expect(env).not.toContain("SECRET");
    expect(env).not.toContain("partialFingerprints");
    const results = (
      r.envelope as { log: { runs: { results: Record<string, unknown>[] }[] } }
    ).log.runs[0].results;
    expect(results[2]).not.toHaveProperty("ruleId");
    expect(results[3]).toEqual({
      message: { text: "Imported observation; not independently verified." },
    });
    expect(JSON.stringify(r.findings)).not.toContain("SECRET");
  });

  it("ZAP alert missing instances[] is a file-level defect, envelope null", () => {
    const r = parse(
      "zap-baseline",
      JSON.stringify({
        site: [{ alerts: [{ pluginid: "10015", riskdesc: "High" }] }],
      }),
    );
    expect(r.envelope).toBeNull();
    expect(r.defects).toEqual([{ record: 0, message: "Invalid ZAP alert" }]);
    const noAlerts = parse(
      "zap-full",
      JSON.stringify({ site: [{ name: "https://www.example.com" }] }),
    );
    expect(noAlerts.envelope).toBeNull();
    expect(noAlerts.defects).toEqual([
      { record: 0, message: "Invalid ZAP site" },
    ]);
  });

  it("nuclei template-id preserved separately from severity and message", () => {
    const r = parse(
      "nuclei",
      jsonl([
        {
          "template-id": "missing-header",
          "matched-at": "https://www.example.com/?token=SECRET-Q-003",
          info: {
            name: "SECRET-TITLE-003",
            severity: "low",
            description: "SECRET-DESC-003",
          },
          "extracted-results": ["SECRET-EVID-003"],
          request: "SECRET-REQ-003",
          response: "SECRET-RESP-003",
        },
        {
          "template-id": "bad id with spaces",
          "matched-at": "https://www.example.com/two",
          info: { severity: "severe" },
        },
      ]),
    );
    expect(r.defects).toEqual([]);
    expect(r.findings[0]).toMatchObject({
      producer: "nuclei",
      ruleId: "missing-header",
      templateId: "missing-header",
      severity: "note",
      parameter: null,
    });
    expect(r.findings[0]).not.toHaveProperty("message");
    expect(r.findings[1]).toMatchObject({
      ruleId: null,
      templateId: "bad id with spaces",
      severity: "note",
    });
    expect(r.uncertainRule).toBe(1);
    expect(r.uncertainSeverity).toBe(1);
    expect(JSON.stringify(r.envelope)).not.toContain("SECRET");
    expect(JSON.stringify(r.findings)).not.toContain("SECRET");
  });
});
