import { afterEach, expect, test } from "bun:test";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stagedCheck } from "./check.ts";

const repos: string[] = [];
afterEach(() => {
  for (const repo of repos.splice(0)) rmSync(repo, { recursive: true, force: true });
});

function git(repo: string, ...args: string[]) {
  const result = Bun.spawnSync(["git", "-c", "user.name=Aegis fixture", "-c", "user.email=fixture@example.invalid",
    "-c", "core.hooksPath=/dev/null", ...args], { cwd: repo });
  if (result.exitCode) throw new Error(result.stderr.toString());
}

function fixture() {
  const repo = mkdtempSync(join(tmpdir(), "aegis-check-"));
  repos.push(repo);
  git(repo, "init", "-q");
  return repo;
}

const file = "material.txt";
const clean = "safe fixture text\n";
const marker = "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n";

test("checks an initial commit and ignores an unstaged unsafe change", async () => {
  const repo = fixture();
  writeFileSync(join(repo, file), clean);
  git(repo, "add", "--", file);
  writeFileSync(join(repo, file), marker);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("passed");
  expect(result.scanned).toBe(1);
});

test("blocks staged secret-shaped content after the working copy was cleaned without exposing it", async () => {
  const repo = fixture();
  writeFileSync(join(repo, file), marker);
  git(repo, "add", "--", file);
  writeFileSync(join(repo, file), clean);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("blocked");
  expect(result.findings.some((f) => f.rule.endsWith("/private-key-block"))).toBe(true);
  expect(JSON.stringify(result)).not.toContain("not-a-real-key");
});

test("ignores a staged deletion and an unstaged file", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "safe.txt"), clean);
  git(repo, "add", "--", "safe.txt");
  git(repo, "commit", "-qm", "baseline");
  git(repo, "rm", "--", "safe.txt");
  writeFileSync(join(repo, file), marker);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("passed");
  expect(result.scanned).toBe(0);
});

test("symlink is incomplete and does not read its target", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "not-staged.txt"), marker);
  symlinkSync("not-staged.txt", join(repo, "staged.txt"));
  git(repo, "add", "--", "staged.txt");
  const result = await stagedCheck(repo);
  expect(result.status).toBe("incomplete");
  expect(result.scanned).toBe(0);
  expect(result.findings).toEqual([]);
  expect(result.gaps).toHaveLength(1);
});

test("out-of-budget text does not pass", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "too-long.txt"), "a".repeat(2001));
  git(repo, "add", "--", "too-long.txt");
  expect((await stagedCheck(repo)).status).toBe("incomplete");
});

test("staged npm metadata advertises a pack but never reports unrun checks as coverage", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "package.json"), '{"name":"fixture","private":true}\n');
  git(repo, "add", "--", "package.json");
  const normal = await stagedCheck(repo);
  expect(normal.status).toBe("passed");
  expect(normal.packs).toContainEqual({ id: "npm-advisory", required: false, status: "not-run",
    scope: "staged-npm-dependency-metadata" });
  const required = await stagedCheck(repo, ["npm-advisory"]);
  expect(required.status).toBe("incomplete");
  expect(required.packs[1]?.required).toBe(true);
  expect(required.gaps).toContainEqual({ reason: "required pack npm-advisory did not run" });
});

test("a required unavailable pack remains incomplete even on an empty index", async () => {
  const repo = fixture();
  const required = await stagedCheck(repo, ["npm-advisory"]);
  expect(required.status).toBe("incomplete");
  expect(required.packs[0]?.status).toBe("complete");
});
