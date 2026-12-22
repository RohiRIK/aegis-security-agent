import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, readdir, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { CACHE_DIR, purgeLegacyCache } from "./scan-cache.ts";

let root: string;
let cwd: string;
let outside: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "scan-cache-test-"));
  cwd = join(root, "repo");
  outside = join(root, "outside");
  await mkdir(cwd);
  await mkdir(outside);
});
afterEach(() => rm(root, { recursive: true, force: true }));

describe("purgeLegacyCache", () => {
  test("removes old JSON entries and leaves other files", async () => {
    await mkdir(join(cwd, CACHE_DIR), { recursive: true });
    await writeFile(join(cwd, CACHE_DIR, "a.json"), "{}");
    await writeFile(join(cwd, CACHE_DIR, "notes.txt"), "keep");
    expect(await purgeLegacyCache(cwd)).toBe(1);
    expect(await readdir(join(cwd, CACHE_DIR))).toEqual(["notes.txt"]);
  });

  test("does nothing without a cache directory", async () => {
    expect(await purgeLegacyCache(cwd)).toBe(0);
  });

  test("a symlinked scan-cache never deletes files elsewhere", async () => {
    await writeFile(join(outside, "data.json"), "{}");
    await mkdir(join(cwd, ".aegis"));
    await symlink(outside, join(cwd, CACHE_DIR));
    expect(await purgeLegacyCache(cwd)).toBe(0);
    expect(await readdir(outside)).toEqual(["data.json"]);
  });

  test("a symlinked .aegis never deletes files elsewhere", async () => {
    await mkdir(join(outside, "scan-cache"));
    await writeFile(join(outside, "scan-cache", "data.json"), "{}");
    await symlink(outside, join(cwd, ".aegis"));
    expect(await purgeLegacyCache(cwd)).toBe(0);
    expect(await readdir(join(outside, "scan-cache"))).toEqual(["data.json"]);
  });
});
