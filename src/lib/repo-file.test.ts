import { afterEach, beforeEach, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { readRepoFile } from "./repo-file.ts";

let root: string;
let repo: string;
beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "aegis-repo-file-"));
  repo = join(root, "repo");
  await mkdir(repo);
  await writeFile(join(root, "outside.json"), "outside");
  await writeFile(join(repo, "inside.json"), "inside");
});
afterEach(() => rm(root, { recursive: true, force: true }));

test("reads a regular file and a symlink that stays inside the repo", async () => {
  await symlink("inside.json", join(repo, "link.json"));
  expect(await readRepoFile(repo, "inside.json")).toBe("inside");
  expect(await readRepoFile(repo, "link.json")).toBe("inside");
});

test("refuses a file or a parent directory that links outside the repo", async () => {
  await symlink(join(root, "outside.json"), join(repo, "package.json"));
  await symlink(root, join(repo, "sub"));
  expect(readRepoFile(repo, "package.json")).rejects.toThrow("outside");
  expect(readRepoFile(repo, "sub/outside.json")).rejects.toThrow("outside");
  expect(readRepoFile(repo, "../outside.json")).rejects.toThrow("outside");
});

test("refuses a device, a directory and an oversized file without reading them", async () => {
  await symlink("/dev/zero", join(repo, "zero"));
  await mkdir(join(repo, "dir"));
  expect(readRepoFile(repo, "zero")).rejects.toThrow();
  expect(readRepoFile(repo, "dir")).rejects.toThrow("not a regular file");
  expect(readRepoFile(repo, "inside.json", 3)).rejects.toThrow("larger than");
});

test("a FIFO does not block", async () => {
  Bun.spawnSync(["mkfifo", join(repo, "pipe")]);
  expect(readRepoFile(repo, "pipe")).rejects.toThrow("not a regular file");
});
