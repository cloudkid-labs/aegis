import { afterEach, describe, expect, it } from "vitest";
import { spawnSync } from "node:child_process";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const rootDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const cliPath = path.join(rootDir, "scripts", "blue-team-scan.mjs");
const tempDirs = [];

afterEach(async () => {
  while (tempDirs.length) {
    const dir = tempDirs.pop();
    await fs.rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 20 });
  }
});

async function tempDir() {
  const dir = await fs.mkdtemp(path.join(os.tmpdir(), "aegis-blue-cli-"));
  tempDirs.push(dir);
  return dir;
}

function runCli(args, cwd) {
  return spawnSync(process.execPath, [cliPath, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 10000,
  });
}

describe("blue team CLI help and refusal paths", () => {
  it("prints usage for --help with zero writes", async () => {
    const cwd = await tempDir();
    const result = runCli(["--help"], cwd);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain("--target");
    expect(result.stdout).toContain("--authorized-by");
    expect(result.stdout).toContain("--confirm-authorized");
    expect(result.stdout).toContain("--allow-private");
    expect(result.stdout).toMatch(/local-only/i);
    expect(await fs.readdir(cwd)).toEqual([]);
  });

  it("refuses without --confirm-authorized or --authorized-by and writes nothing", async () => {
    const cwd = await tempDir();
    const out = path.join(cwd, "out");
    const noConfirm = runCli(
      ["--target", "lab.example.test", "--authorized-by", "Alice", "--out", out],
      cwd,
    );
    expect(noConfirm.status).not.toBe(0);
    expect(noConfirm.stderr).toMatch(/confirm-authorized/i);
    await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });

    const noName = runCli(
      ["--target", "lab.example.test", "--confirm-authorized", "--out", out],
      cwd,
    );
    expect(noName.status).not.toBe(0);
    expect(noName.stderr).toMatch(/authorized-by/i);
    await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });

    const blankName = runCli(
      ["--target", "lab.example.test", "--authorized-by", "   ", "--confirm-authorized", "--out", out],
      cwd,
    );
    expect(blankName.status).not.toBe(0);
    expect(blankName.stderr).toMatch(/authorized-by/i);
    await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });

    for (const badName of ["\u200b", "Alice\u200b", "\ufeff", "Alice\u00ad"]) {
      const result = runCli(
        ["--target", "lab.example.test", "--authorized-by", badName, "--confirm-authorized", "--out", out],
        cwd,
      );
      expect(result.status).not.toBe(0);
      expect(result.stderr).toMatch(/--authorized-by/i);
      expect(result.stderr).toMatch(/Error:/i);
      await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });
    }
    expect(await fs.readdir(cwd)).toEqual([]);
  });

  it("refuses invalid target syntax and non-empty output directories before network activity", async () => {
    const cwd = await tempDir();
    const out = path.join(cwd, "out");
    const badTarget = runCli(
      [
        "--target",
        "https://example.com/path",
        "--authorized-by",
        "Alice",
        "--confirm-authorized",
        "--out",
        out,
      ],
      cwd,
    );
    expect(badTarget.status).not.toBe(0);
    expect(badTarget.stderr).toMatch(/Error:/);
    await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });

    const existing = path.join(cwd, "existing");
    await fs.mkdir(existing);
    await fs.writeFile(path.join(existing, "keep.txt"), "keep", "utf8");
    const nonEmpty = runCli(
      [
        "--target",
        "example.com",
        "--authorized-by",
        "Alice",
        "--confirm-authorized",
        "--out",
        existing,
      ],
      cwd,
    );
    expect(nonEmpty.status).not.toBe(0);
    expect(nonEmpty.stderr).toMatch(/not empty/i);
    expect(await fs.readdir(existing)).toEqual(["keep.txt"]);
    await expect(fs.stat(out)).rejects.toMatchObject({ code: "ENOENT" });
  });
});
