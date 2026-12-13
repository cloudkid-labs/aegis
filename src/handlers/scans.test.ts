import { describe, expect, it } from "vitest";
import type { Env } from "../env";
import { memoryScanStore } from "../test-support/memory-store";
import type { Finding, ScanRecord } from "../types";
import { handleRawArtifact } from "./scans";

/**
 * handleRawArtifact against memoryScanStore and a fake ARTIFACTS bucket.
 * The route wiring (operator gate, path shape) is pinned in
 * src/server/api.test.ts; here the handler rules are pinned directly:
 * scan + finding must exist, the stored key must be exactly this scan's
 * raw prefix with a plain filename, and only then is R2 read.
 */

const SCAN = "a".repeat(32);
const OTHER_SCAN = "c".repeat(32);
const FINDING = "b".repeat(64);

function scanRecord(id: string = SCAN): ScanRecord {
  const now = new Date().toISOString();
  return {
    id, target: "https://example.com/", phase: "invasion", status: "completed",
    parentScanId: null, executor: "github", externalUrl: null,
    createdAt: now, updatedAt: now, completedAt: now, error: null, options: null,
  };
}

function findingRecord(rawRef: string | null): Finding {
  return {
    id: FINDING, scanId: SCAN, tool: "zap-full", severity: "high", confidence: "high",
    title: "A finding", description: "", url: "https://example.com/",
    parameter: null, evidence: null, cwe: null, remediation: null,
    rawRef, proof: null, createdAt: new Date().toISOString(),
  };
}

interface FakeObject {
  text?: () => Promise<string>;
  arrayBuffer?: () => Promise<ArrayBuffer>;
}

function fakeBucket(objects: Record<string, FakeObject>, calls: string[] = []): R2Bucket {
  return {
    get: async (key: string) => {
      calls.push(key);
      const obj = objects[key];
      return obj ? (obj as unknown as R2Object) : null;
    },
  } as unknown as R2Bucket;
}

function envWith(bucket: R2Bucket): Env {
  return { ARTIFACTS: bucket } as unknown as Env;
}

async function seededStore(rawRef: string | null) {
  const store = memoryScanStore();
  await store.create(scanRecord());
  await store.insertFindings([findingRecord(rawRef)]);
  return store;
}

describe("handleRawArtifact", () => {
  it("serves a .json raw artifact with a JSON content type and the exact body", async () => {
    const key = `scans/${SCAN}/raw/zap-full-123.json`;
    const body = '{"alerts":[]}';
    const calls: string[] = [];
    const store = await seededStore(key);
    const env = envWith(fakeBucket({ [key]: { text: async () => body } }, calls));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(res.headers.get("content-disposition")).toBe("inline");
    expect(await res.text()).toBe(body);
    expect(calls).toEqual([key]);
  });

  it("serves a non-JSON raw artifact as text/plain", async () => {
    const key = `scans/${SCAN}/raw/wordlist-9.txt`;
    const store = await seededStore(key);
    const env = envWith(fakeBucket({ [key]: { text: async () => "one\ntwo\n" } }));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);

    expect(res.status).toBe(200);
    expect(res.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(await res.text()).toBe("one\ntwo\n");
  });

  it("decodes arrayBuffer bodies when the object has no text()", async () => {
    const key = `scans/${SCAN}/raw/nuclei-7.json`;
    const store = await seededStore(key);
    const env = envWith(fakeBucket({
      [key]: { arrayBuffer: async () => new TextEncoder().encode('{"héllo":1}').buffer as ArrayBuffer },
    }));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(200);
    expect(await res.text()).toBe('{"héllo":1}');
  });

  it("404s an unknown scan without querying the bucket", async () => {
    const calls: string[] = [];
    const store = memoryScanStore();
    const env = envWith(fakeBucket({}, calls));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(404);
    expect(calls).toEqual([]);
  });

  it("404s an unknown finding", async () => {
    const store = await seededStore(`scans/${SCAN}/raw/zap-full-1.json`);
    const env = envWith(fakeBucket({}));

    const res = await handleRawArtifact(env, store, SCAN, "d".repeat(64));
    expect(res.status).toBe(404);
  });

  it("404s when the finding has no rawRef", async () => {
    const store = await seededStore(null);
    const env = envWith(fakeBucket({}));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(404);
  });

  it("404s when the R2 object is missing", async () => {
    const store = await seededStore(`scans/${SCAN}/raw/gone.json`);
    const env = envWith(fakeBucket({}));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(404);
    expect(await res.json()).toEqual({ error: "Raw artifact not found" });
  });

  it("refuses a rawRef with a dot-dot traversal segment before reaching R2", async () => {
    const key = `scans/${SCAN}/raw/../secret.json`;
    const calls: string[] = [];
    const store = await seededStore(key);
    const env = envWith(fakeBucket({ [key]: { text: async () => "secret" } }, calls));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(404);
    expect(calls).toEqual([]);
  });

  it("refuses a rawRef under a different scan's prefix before reaching R2", async () => {
    const key = `scans/${OTHER_SCAN}/raw/zap-full-1.json`;
    const calls: string[] = [];
    const store = await seededStore(key);
    const env = envWith(fakeBucket({ [key]: { text: async () => "other scan" } }, calls));

    const res = await handleRawArtifact(env, store, SCAN, FINDING);
    expect(res.status).toBe(404);
    expect(calls).toEqual([]);
  });
});
