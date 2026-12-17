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

test("npm input evidence binds to the staged lockfile, not its working-tree replacement", async () => {
  const repo = fixture();
  const path = join(repo, "package-lock.json");
  writeFileSync(path, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/example": { version: "1.0.0" } } }));
  git(repo, "add", "--", "package-lock.json");
  const original = await stagedCheck(repo);
  expect(original.npmInputEvidence?.locks[0]).toMatchObject({ shape: "v3-root-entry", packageEntries: 1 });
  writeFileSync(path, '{"lockfileVersion": 2, "packages":{}}');
  expect((await stagedCheck(repo)).npmInputEvidence).toEqual(original.npmInputEvidence);
  git(repo, "add", "--", "package-lock.json");
  const different = await stagedCheck(repo);
  expect(different.npmInputEvidence?.stagedDiffSha256).not.toBe(original.npmInputEvidence?.stagedDiffSha256);
  expect(different.npmInputEvidence?.locks[0]).toMatchObject({ shape: "unsupported" });
  expect(different.packs[1]?.status).toBe("not-run");
});

async function npmCache(entries: unknown[], now = Date.now()) {
  const { sha256 } = await import("../core/staged-npm-evidence.ts");
  const directory = mkdtempSync(join(tmpdir(), "aegis-npm-cache-"));
  repos.push(directory);
  const payload = Buffer.from(JSON.stringify({schema: "aegis/npm-advisories-v1", entries}));
  const manifest = Buffer.from(JSON.stringify({schema: "aegis/offline-npm-cache-v1", payloadSha256: sha256(payload),
    payloadBytes: payload.length, preparedAtMs: now - 1000, expiresAtMs: now + 60_000}));
  writeFileSync(join(directory, "manifest.json"), manifest);
  writeFileSync(join(directory, "advisories.json"), payload);
  return { id: "builtin" as const, directory, pin: sha256(manifest) };
}

function npmLock(version: string, options: {alias?: string; declared?: string} = {}) {
  const name = options.alias ?? "example-fixture";
  return JSON.stringify({lockfileVersion: 3, packages: {
    "": { dependencies: {"example-fixture": options.declared ?? version} },
    "node_modules/example-fixture": { name, version, resolved: "https://registry.npmjs.org/" + name + "/-/" + name + "-" + version + ".tgz" },
  }});
}

test("built-in npm matcher blocks staged entries and ignores the unstaged replacement", async () => {
  const repo = fixture(), path = join(repo, "package-lock.json");
  const cache = await npmCache([{ id: "FIXTURE-1", name: "example-fixture", from: "1.0.0", fixed: "1.1.0", severity: "high" }]);
  writeFileSync(path, npmLock("1.0.0"));
  git(repo, "add", "package-lock.json");
  writeFileSync(path, npmLock("1.1.0"));
  const blocked = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(blocked.status).toBe("blocked");
  expect(blocked.npmEngine).toEqual({id:"builtin", manifestSha256:cache.pin});
  expect(blocked.findings).toContainEqual({path:"package-lock.json", rule:"FIXTURE-1", severity:"high",
    message:"example-fixture@1.0.0 matches the builtin offline advisory snapshot"});
  git(repo, "add", "package-lock.json");
  const fixed = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(fixed.status).toBe("passed");
  expect(fixed.packs[1]?.status).toBe("complete");
});

test("built-in npm matcher treats stale, mismatched, missing or unsupported evidence as incomplete", async () => {
  const repo = fixture();
  const cache = await npmCache([]);
  const stale = await npmCache([], Date.now() - 120_000);
  writeFileSync(join(repo, "package-lock.json"), npmLock("1.1.0"));
  git(repo, "add", "package-lock.json");
  for (const options of [stale, {...cache, pin:"f".repeat(64)}, {...cache, directory:repo}]) {
    expect((await stagedCheck(repo, ["npm-advisory"], options)).status).toBe("incomplete");
  }
  writeFileSync(join(repo, "package.json"), '{"dependencies":{"example-fixture":"2.0.0"}}');
  git(repo, "add", "package.json");
  expect((await stagedCheck(repo, ["npm-advisory"], cache)).status).toBe("incomplete");
  git(repo, "rm", "-f", "--cached", "package.json");
  writeFileSync(join(repo, "package-lock.json"), npmLock("1.1.0", {alias:"other-package"}));
  git(repo, "add", "package-lock.json");
  expect((await stagedCheck(repo, ["npm-advisory"], cache)).status).toBe("incomplete");
});

test("missing transitive npm entry cannot pass a required pack and does not downgrade independent text coverage", async () => {
  const repo = fixture();
  const cache = await npmCache([]);
  const lock = JSON.parse(npmLock("1.1.0"));
  lock.packages["node_modules/example-fixture"].dependencies = {"missing-fixture":"1.0.0"};
  writeFileSync(join(repo, "package-lock.json"), JSON.stringify(lock));
  git(repo, "add", "package-lock.json");
  const result = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(result.status).toBe("incomplete");
  expect(result.packs.map((p) => p.status)).toEqual(["complete", "incomplete"]);
  expect(result.gaps).toContainEqual({path:"package-lock.json",reason:"staged npm lock has unresolved required dependency entries"});
});
