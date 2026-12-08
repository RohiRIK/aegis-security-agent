import { existsSync, realpathSync } from "node:fs";
import { join, resolve } from "node:path";
import { runGit } from "./git.ts";

/**
 * Replaced at build time (`scripts/build.ts` passes `--define`) with the short
 * commit the package or binary was built from. Absent when running from source.
 */
declare const AEGIS_BUILD_COMMIT: string | undefined;

const SHA = /^[0-9a-f]{7,40}$/;

/** The commit embedded by the build, or undefined (source run, or not built from git). */
export function embeddedCommit(): string | undefined {
  const value = typeof AEGIS_BUILD_COMMIT === "string" ? AEGIS_BUILD_COMMIT : undefined;
  return value && SHA.test(value) ? value.slice(0, 7) : undefined;
}

/**
 * Commit of a source checkout of Aegis itself (`bun src/cli/index.ts`, the
 * Claude Code marketplace clone). Only asked when the package root holds its
 * own `.git` and git agrees that root is the top level, so an Aegis copy
 * inside some other repository never reports that repository's commit.
 * Undefined when git is missing or anything looks off.
 */
export async function sourceCommit(packageRoot: string): Promise<string | undefined> {
  try {
    if (!existsSync(join(packageRoot, ".git"))) return undefined;
    const top = await runGit(["-C", packageRoot, "rev-parse", "--show-toplevel"]);
    if (top.exitCode !== 0 || realpathSync(top.stdout.trim()) !== realpathSync(packageRoot)) return undefined;
    const head = await runGit(["-C", packageRoot, "rev-parse", "--short=7", "HEAD"]);
    const sha = head.stdout.trim();
    return head.exitCode === 0 && SHA.test(sha) ? sha : undefined;
  } catch {
    return undefined;
  }
}

/** Package root: two levels up from `src/lib` (source) or `dist/cli` (bundle). */
export function packageRoot(): string {
  return resolve(import.meta.dir, "..", "..");
}

/** `1.0.0 (abc1234)`, or `1.0.0 (commit unknown)` when no commit can be found. */
export async function versionLine(version: string, root = packageRoot()): Promise<string> {
  const commit = embeddedCommit() ?? (await sourceCommit(root));
  return `${version} (${commit ?? "commit unknown"})`;
}
