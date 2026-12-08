/**
 * The short commit to embed in a build as AEGIS_BUILD_COMMIT, or "" when this
 * is not a git checkout or git is missing (the CLI then falls back at run time).
 * Uses the same hardened git invocation as the CLI.
 */
import { runGit } from "../src/lib/git.ts";

export async function buildCommit(): Promise<string> {
  try {
    const head = await runGit(["rev-parse", "--short=7", "HEAD"], { cwd: `${import.meta.dir}/..` });
    const sha = head.stdout.trim();
    return head.exitCode === 0 && /^[0-9a-f]{7,40}$/.test(sha) ? sha : "";
  } catch {
    return "";
  }
}

/** `--define` arguments for `bun build`. */
export async function commitDefine(): Promise<string[]> {
  return ["--define", `AEGIS_BUILD_COMMIT=${JSON.stringify(await buildCommit())}`];
}
