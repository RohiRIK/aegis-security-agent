import { afterEach, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readlinkSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { installHook } from "./hook.ts";

const roots: string[] = [];
afterEach(() => {
  for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true });
});
function fixture() {
  const root = mkdtempSync(join(tmpdir(), "aegis-hook-"));
  roots.push(root);
  const repo = join(root, "repo");
  mkdirSync(repo);
  expect(Bun.spawnSync(["git", "init", "-q"], { cwd: repo }).exitCode).toBe(0);
  const hook = join(repo, ".git", "hooks", "pre-commit");
  const launcher = join(root, "Aegis's launcher.ts");
  writeFileSync(launcher, "throw new Error('unit fixture should not execute');\n");
  return { repo, hook, launcher };
}

test("preserves a regular existing hook and a dangling hook symlink", async () => {
  const { repo, hook, launcher } = fixture();
  writeFileSync(hook, "existing hook bytes\n", { mode: 0o700 });
  await expect(installHook(repo, launcher)).rejects.toThrow("left unchanged");
  expect(readFileSync(hook, "utf8")).toBe("existing hook bytes\n");
  rmSync(hook);
  symlinkSync("missing-hook", hook);
  await expect(installHook(repo, launcher)).rejects.toThrow("left unchanged");
  expect(readlinkSync(hook)).toBe("missing-hook");
});

test("rejects a custom hook directory without touching either location", async () => {
  const { repo, hook, launcher } = fixture();
  const custom = join(repo, "custom-hooks");
  mkdirSync(custom);
  expect(Bun.spawnSync(["git", "config", "core.hooksPath", custom], { cwd: repo }).exitCode).toBe(0);
  await expect(installHook(repo, launcher)).rejects.toThrow("Git hook behavior is configured");
  expect(existsSync(hook)).toBe(false);
  expect(existsSync(join(custom, "pre-commit"))).toBe(false);
});

test("concurrent opt-ins leave one complete executable hook", async () => {
  const { repo, hook, launcher } = fixture();
  const outcomes = await Promise.allSettled([installHook(repo, launcher), installHook(repo, launcher)]);
  expect(outcomes.map((outcome) => outcome.status).sort()).toEqual(["fulfilled", "rejected"]);
  expect(readFileSync(hook, "utf8")).toEndWith(" check --staged\n");
});
