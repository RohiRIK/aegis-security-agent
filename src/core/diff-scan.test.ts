import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdir, mkdtemp, realpath, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { changedFilesSince, detectDefaultBranch, gitRevision, isSafeRef } from "../lib/git.ts";
import * as manager from "../lib/provisioner/manager.ts";
import { scannerRunner } from "../lib/scanner.ts";
import { isDependencyManifest, MAX_DIFF_ARGV_FILES, planDiffRun, scannableFiles } from "./diff-scan.ts";
import { scanDirectory, type ToolLocator } from "./orchestrator.ts";

const MD5 = `const h = crypto.createHash("md5").update(x);\n`;

const dirs: string[] = [];
afterEach(async () => {
  while (dirs.length > 0) await rm(dirs.pop()!, { recursive: true, force: true });
});

async function tempDir(): Promise<string> {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "aegis-diff-")));
  dirs.push(dir);
  return dir;
}

/** Runs git in `dir` with a fixed identity and no global or system config. */
function git(dir: string, ...args: string[]): string {
  const res = Bun.spawnSync(
    ["git", "-c", "user.email=test@example.invalid", "-c", "user.name=test", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", ...args],
    { cwd: dir, env: { PATH: process.env.PATH ?? "", HOME: dir, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" } },
  );
  if (res.exitCode !== 0) throw new Error(`git ${args.join(" ")}: ${res.stderr.toString()}`);
  return res.stdout.toString().trim();
}

async function write(dir: string, files: Record<string, string>): Promise<void> {
  for (const [name, body] of Object.entries(files)) await Bun.write(join(dir, name), body);
}

/**
 * main: base.ts (md5), keep.ts, gone.ts, package.json, .gitignore (ignored.log).
 * feature: committed edit to keep.ts, deletes gone.ts; then an unstaged edit
 * to src/app/a.ts (committed on main), an untracked new.ts and an ignored file.
 */
async function featureRepo(): Promise<string> {
  const dir = await tempDir();
  git(dir, "init", "-q");
  await write(dir, {
    "base.ts": MD5,
    "keep.ts": "export const a = 1;\n",
    "gone.ts": "export const g = 1;\n",
    "src/app/a.ts": "export const x = 1;\n",
    "package.json": "{}\n",
    ".gitignore": "*.log\n",
  });
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "base");
  git(dir, "checkout", "-q", "-b", "feature");
  await write(dir, { "keep.ts": MD5 });
  await rm(join(dir, "gone.ts"));
  git(dir, "add", "-A");
  git(dir, "commit", "-q", "-m", "feature");
  await write(dir, { "src/app/a.ts": MD5, "new.ts": "export const n = 1;\n", "ignored.log": MD5 });
  return dir;
}

describe("changedFilesSince", () => {
  test("committed, unstaged and untracked changes versus the default branch; deletions and ignored files left out", async () => {
    const dir = await featureRepo();
    expect(await detectDefaultBranch(dir)).toBe("main");
    const sel = await changedFilesSince(dir);
    expect(sel.ok).toBe(true);
    if (!sel.ok) return;
    expect(sel.baseRef).toBe("main");
    expect(sel.mergeBase).toBe(git(dir, "rev-parse", "main"));
    expect(sel.files).toEqual(["keep.ts", "new.ts", "src/app/a.ts"]);
  });

  test("an explicit base ref, and paths limited and relative to a subdirectory", async () => {
    const dir = await featureRepo();
    const sel = await changedFilesSince(dir, "HEAD");
    expect(sel.ok && sel.files).toEqual(["new.ts", "src/app/a.ts"]);
    const sub = await changedFilesSince(join(dir, "src"), "main");
    expect(sub.ok && sub.files).toEqual(["app/a.ts"]);
  });

  test("origin/HEAD wins over a local main", async () => {
    const dir = await featureRepo();
    git(dir, "branch", "trunk", "main");
    git(dir, "update-ref", "refs/remotes/origin/trunk", "trunk");
    git(dir, "symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/trunk");
    expect(await detectDefaultBranch(dir)).toBe("origin/trunk");
  });

  test("not a git repo, no commits, unknown or unsafe refs fail with a reason", async () => {
    const plain = await tempDir();
    const notGit = await changedFilesSince(plain);
    expect(notGit).toEqual({ ok: false, reason: "the target is not inside a git work tree" });

    const empty = await tempDir();
    git(empty, "init", "-q");
    expect(await changedFilesSince(empty)).toEqual({ ok: false, reason: "the repository has no commits yet" });

    const dir = await featureRepo();
    const unknown = await changedFilesSince(dir, "no-such-branch");
    expect(unknown.ok).toBe(false);
    expect(!unknown.ok && unknown.reason).toContain("does not resolve");
    expect(await changedFilesSince(dir, "--output=/tmp/x")).toEqual({ ok: false, reason: 'invalid base ref "--output=/tmp/x"' });
    expect(isSafeRef("-x")).toBe(false);
    expect(isSafeRef("origin/main")).toBe(true);
  });

  test("no default branch at all", async () => {
    const dir = await tempDir();
    git(dir, "init", "-q", "-b", "trunk");
    await write(dir, { "a.ts": "1\n" });
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "a");
    const sel = await changedFilesSince(dir);
    expect(!sel.ok && sel.reason).toContain("no default branch found");
  });
});

describe("gitRevision", () => {
  test("full sha and dirty flag; null outside git", async () => {
    const dir = await featureRepo();
    const rev = await gitRevision(dir);
    expect(rev?.sha).toBe(git(dir, "rev-parse", "HEAD"));
    expect(rev?.dirty).toBe(true);
    git(dir, "add", "-A");
    git(dir, "commit", "-q", "-m", "all");
    expect((await gitRevision(dir))?.dirty).toBe(false);
    expect(await gitRevision(await tempDir())).toBeNull();
  });
});

describe("planDiffRun", () => {
  test("trivy runs on the whole tree only when a manifest changed", () => {
    expect(planDiffRun("trivy", ["src/a.ts"], ["/r/src/a.ts"])).toEqual({
      kind: "skip",
      reason: "diff mode: no dependency manifest or lockfile changed",
    });
    const plan = planDiffRun("trivy", ["web/package-lock.json", "a.ts"], []);
    expect(plan.kind).toBe("whole");
    expect(plan.kind === "whole" && plan.note).toContain("web/package-lock.json");
  });

  test("semgrep and trufflehog get the files, are skipped with none, scan the whole tree over the limit", () => {
    expect(planDiffRun("semgrep", ["a.ts"], ["/r/a.ts"])).toEqual({ kind: "files", files: ["/r/a.ts"] });
    expect(planDiffRun("trufflehog", ["gone.ts"], [])).toEqual({ kind: "skip", reason: "diff mode: no changed files to scan" });
    const many = Array.from({ length: MAX_DIFF_ARGV_FILES + 1 }, (_, i) => `/r/${i}.ts`);
    expect(planDiffRun("semgrep", many, many).kind).toBe("whole");
  });

  test("single-directory tools are skipped", () => {
    expect(planDiffRun("gitleaks", ["a.ts"], ["/r/a.ts"]).kind).toBe("skip");
    expect(planDiffRun("njsscan", ["a.ts"], ["/r/a.ts"]).kind).toBe("skip");
  });

  test("isDependencyManifest", () => {
    for (const p of ["package.json", "a/b/go.sum", "requirements-dev.txt", "x/App.csproj", "uv.lock"]) {
      expect(isDependencyManifest(p)).toBe(true);
    }
    for (const p of ["src/package.ts", "README.md", "go.mod.bak"]) expect(isDependencyManifest(p)).toBe(false);
  });

  test("scannableFiles drops deleted, symlinked and excluded paths", async () => {
    const dir = await tempDir();
    await write(dir, { "a.ts": "1", "skip/b.ts": "2" });
    await symlink(join(dir, "a.ts"), join(dir, "link.ts"));
    const files = await scannableFiles(dir, ["a.ts", "gone.ts", "link.ts", "skip/b.ts"], (f) => f?.startsWith("skip/") ?? false);
    expect(files).toEqual([join(dir, "a.ts")]);
  });
});

describe("scanDirectory with diff", () => {
  const nothingInstalled: ToolLocator = () => null;

  test("built-in rules read only the changed files, and coverage says so", async () => {
    const dir = await featureRepo();
    const report = await scanDirectory(dir, { locate: nothingInstalled, diff: {} });
    const files = report.findings.filter((f) => f.ruleId === "weak-crypto/weak-hash-md5").map((f) => f.location?.file).sort();
    // base.ts (unchanged) and ignored.log (gitignored) are not scanned.
    expect(files).toEqual(["keep.ts", "src/app/a.ts"]);
    expect(report.filesScanned).toBe(3);
    const cov = report.coverage!;
    expect(cov.mode).toBe("diff");
    expect(cov.baseRef).toBe("main");
    expect(cov.changedFiles).toBe(3);
    expect(cov.commitSha).toBe(git(dir, "rev-parse", "HEAD"));
    expect(cov.dirty).toBe(true);
    expect(cov.toolsSkipped.find((t) => t.name === "semgrep")?.reason).toContain("not installed");
  });

  test("a full scan of the same tree reads every file", async () => {
    const dir = await featureRepo();
    const report = await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig: true });
    expect(report.coverage?.mode).toBe("full");
    expect(report.coverage?.fallbackReason).toBeUndefined();
    const files = report.findings.filter((f) => f.ruleId === "weak-crypto/weak-hash-md5").map((f) => f.location?.file);
    expect(files).toContain("base.ts");
  });

  test("outside git, --diff falls back to a full scan with the reason", async () => {
    const dir = await tempDir();
    await write(dir, { "a.ts": MD5 });
    const report = await scanDirectory(dir, { locate: nothingInstalled, diff: {} });
    expect(report.coverage?.mode).toBe("full");
    expect(report.coverage?.fallbackReason).toBe("the target is not inside a git work tree");
    expect(report.coverage?.commitSha).toBeUndefined();
    expect(report.findings.some((f) => f.location?.file === "a.ts")).toBe(true);
  });

  test("semgrep gets the changed files; trivy, gitleaks and njsscan are skipped with diff reasons", async () => {
    const dir = await featureRepo();
    const all: ToolLocator = (tool) => `/fake/${tool}`;
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok", exitCode: 0, stdout: '{"results":[],"errors":[]}', stderr: "", degraded: false, durationMs: 1,
    });
    try {
      const report = await scanDirectory(dir, { locate: all, diff: {} });
      const calls = run.mock.calls.map((c) => c[0] as string[]);
      const semgrep = calls.find((argv) => argv.includes("scan"))!;
      expect(semgrep.slice(-3)).toEqual([join(dir, "keep.ts"), join(dir, "new.ts"), join(dir, "src/app/a.ts")]);
      const trufflehog = calls.find((argv) => argv.includes("filesystem"))!;
      expect(trufflehog.slice(-3)).toEqual([join(dir, "keep.ts"), join(dir, "new.ts"), join(dir, "src/app/a.ts")]);
      const byName = Object.fromEntries(report.scanners.map((s) => [s.name, s]));
      expect(byName.trivy!.status).toBe("skipped");
      expect(byName.trivy!.detail).toBe("diff mode: no dependency manifest or lockfile changed");
      expect(byName.gitleaks!.detail).toStartWith("diff mode:");
      expect(byName.semgrep!.detail).toContain("diff mode: 3 changed file(s)");
      expect(report.coverage!.toolsRun).toContain("semgrep");
      expect(report.coverage!.toolsSkipped.map((t) => t.name)).toEqual(expect.arrayContaining(["trivy", "gitleaks", "njsscan"]));
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  }, 20_000); // asks the installed scanners for their version, which can be slow

  test("a changed lockfile brings trivy back, over the whole tree", async () => {
    const dir = await featureRepo();
    await mkdir(join(dir, "web"), { recursive: true });
    await write(dir, { "web/package-lock.json": "{}\n" });
    const onlyTrivy: ToolLocator = (tool) => (tool === "trivy" ? "/fake/trivy" : null);
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok", exitCode: 0, stdout: JSON.stringify({ Results: [{ Target: "web/package-lock.json", Class: "lang-pkgs", Type: "npm" }] }), stderr: "", degraded: false, durationMs: 1,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrivy, diff: {} });
      const trivy = report.scanners.find((s) => s.name === "trivy")!;
      expect(trivy.status).toBe("ok");
      expect(trivy.detail).toContain("dependency manifest(s) changed");
      expect((run.mock.calls[0]![0] as string[]).at(-1)).toBe(dir);
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });
});
