import { NO_REMOTE_GIT_ENV, runTrackedCommandCapture } from "./scanner.ts";

/**
 * Global flags that stop a scanned repo's `.git/config` (or an inherited
 * `GIT_DIR`) from running an fsmonitor helper, a hook, or a `file://`
 * remote helper. Must appear before the subcommand.
 *
 * `protocol.file.allow=never` also refuses a clone from a local path or a
 * `file://` URL. That is intended: `isGitUrl` (cli/scan.ts) never routes those
 * to a clone (tested there), and a local checkout is scanned in place.
 */
export const SAFE_GIT_FLAGS = [
  "-c",
  "core.fsmonitor=false",
  "-c",
  "core.hooksPath=/dev/null",
  "-c",
  "protocol.file.allow=never",
  "--no-optional-locks",
] as const;

/** `git` plus {@link SAFE_GIT_FLAGS}, then `args` (the subcommand and its flags). */
export function gitArgv(...args: string[]): string[] {
  return ["git", ...SAFE_GIT_FLAGS, ...args];
}

/**
 * Environment for a git child. `GIT_CONFIG_NOSYSTEM` skips `/etc/gitconfig`;
 * `GIT_TERMINAL_PROMPT=0` refuses a credential prompt; inherited `GIT_DIR`,
 * `GIT_WORK_TREE` and `GIT_CONFIG` are cleared so they cannot retarget the
 * command at another repo or inject config. Callers that pass `env` to
 * `Bun.spawn` must drop keys whose value is `undefined` (see
 * {@link runTrackedCommandCapture}).
 *
 * {@link NO_REMOTE_GIT_ENV} keeps git from contacting a remote: in a partial
 * clone, reading a missing object starts a fetch, and the repo's own config
 * chooses the command that fetch runs (`ext::` URLs, `core.sshCommand`).
 */
export function safeGitEnv(extra?: Record<string, string | undefined>): Record<string, string | undefined> {
  return {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_DIR: undefined,
    GIT_WORK_TREE: undefined,
    GIT_CONFIG: undefined,
    ...NO_REMOTE_GIT_ENV,
    ...extra,
  };
}

/**
 * `-c` flags that switch off every content filter the repo at `dir` configures.
 * `git status` and `git diff` run `filter.<name>.clean` / `.process` on files
 * whose stat data changed, and the command comes from the scanned repo's own
 * `.git/config`. An empty command means "no filter". Submodules have their own
 * config, so callers also pass `--ignore-submodules=dirty`.
 *
 * Throws when a filter name cannot be written as a `-c` key: the caller then
 * reports no revision instead of running an unknown command.
 */
export async function filterOverrides(dir: string): Promise<string[]> {
  const listed = await runGit(["-C", dir, "config", "--includes", "--name-only", "-z", "--list"]);
  if (listed.exitCode !== 0) throw new Error("could not read the repository's git configuration");
  const names = new Set<string>();
  for (const key of listed.stdout.split("\0")) {
    const match = /^filter\.([\s\S]+)\.[^.]+$/.exec(key);
    if (match) names.add(match[1] as string);
  }
  return [...names].flatMap((name) => {
    if (/[=\n]/.test(name)) throw new Error("the repository configures a git filter with an unsupported name");
    return ["clean=", "smudge=", "process=", "required=false"].flatMap((setting) => ["-c", `filter.${name}.${setting}`]);
  });
}

/** The transports `isGitUrl` accepts. Only a clone of a URL the user gave may use them. */
const CLONE_PROTOCOLS = "http:https:ssh:git";

/**
 * Runs `git <args>` with {@link gitArgv} and {@link safeGitEnv}, process-group
 * tracked. `clone` allows the network; leave it out for anything that runs in
 * an existing repository.
 */
export async function runGit(
  args: string[],
  options?: { cwd?: string; configure?: string[]; clone?: boolean },
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return runTrackedCommandCapture(gitArgv(...(options?.configure ?? []), ...args), {
    cwd: options?.cwd,
    env: safeGitEnv(options?.clone ? { GIT_ALLOW_PROTOCOL: CLONE_PROTOCOLS } : undefined),
  });
}

// ---------------------------------------------------------------------------
// Revision and diff selection (`aegis scan --diff`)
// ---------------------------------------------------------------------------

/** The checked-out revision of a work tree. */
export type GitRevision = { sha: string; dirty: boolean };

/**
 * Full `HEAD` sha and whether `git status` shows any change (untracked files
 * included), or null outside git and before the first commit.
 */
export async function gitRevision(dir: string): Promise<GitRevision | null> {
  try {
    const sha = await resolveCommit(dir, "HEAD");
    if (!sha) return null;
    const status = await runGit(["-C", dir, "status", "--porcelain", "-z", "--untracked-files=normal", "--ignore-submodules=dirty"], {
      configure: await filterOverrides(dir),
    });
    return { sha, dirty: status.exitCode !== 0 || status.stdout.length > 0 };
  } catch {
    return null;
  }
}

/** A user-supplied ref is passed to git as an argument: refuse anything git could read as an option. */
export function isSafeRef(ref: string): boolean {
  return ref.length > 0 && !ref.startsWith("-") && !/[\0\r\n]/.test(ref);
}

async function resolveCommit(dir: string, ref: string): Promise<string | null> {
  const res = await runGit(["-C", dir, "rev-parse", "--verify", "--quiet", `${ref}^{commit}`]);
  const sha = res.stdout.trim();
  return res.exitCode === 0 && /^[0-9a-f]{40,64}$/.test(sha) ? sha : null;
}

/**
 * The default branch to diff against: the branch `origin/HEAD` points at, else
 * the first of `origin/main`, `origin/master`, `main`, `master` that exists.
 */
export async function detectDefaultBranch(dir: string): Promise<string | null> {
  const head = await runGit(["-C", dir, "symbolic-ref", "--quiet", "--short", "refs/remotes/origin/HEAD"]);
  const fromOrigin = head.stdout.trim();
  if (head.exitCode === 0 && fromOrigin && (await resolveCommit(dir, fromOrigin))) return fromOrigin;
  for (const candidate of ["origin/main", "origin/master", "main", "master"]) {
    if (await resolveCommit(dir, candidate)) return candidate;
  }
  return null;
}

export type DiffSelection =
  | {
      ok: true;
      /** The ref the diff is against, as given or detected (`origin/main`). */
      baseRef: string;
      /** The commit compared with: `merge-base HEAD <baseRef>`, or the ref's own commit when there is none. */
      mergeBase: string;
      /** Changed, added and untracked paths relative to `dir`, sorted. Deleted files are left out. */
      files: string[];
    }
  | { ok: false; reason: string };

function splitZ(stdout: string): string[] {
  return stdout.split("\0").filter((p) => p.length > 0);
}

/**
 * Files that differ from `base` (default: the detected default branch) under
 * `dir`: everything committed since the merge-base, staged and unstaged edits,
 * and untracked files that `.gitignore` does not hide. Paths are relative to
 * `dir` and limited to it (`--relative`), so `--subpath` scopes the diff too.
 * Never throws; `ok: false` carries the reason a diff is impossible.
 */
export async function changedFilesSince(dir: string, base?: string): Promise<DiffSelection> {
  try {
    if (base !== undefined && !isSafeRef(base)) return { ok: false, reason: `invalid base ref "${base}"` };
    const inside = await runGit(["-C", dir, "rev-parse", "--is-inside-work-tree"]);
    if (inside.exitCode !== 0 || inside.stdout.trim() !== "true") {
      return { ok: false, reason: "the target is not inside a git work tree" };
    }
    if (!(await resolveCommit(dir, "HEAD"))) return { ok: false, reason: "the repository has no commits yet" };

    const baseRef = base ?? (await detectDefaultBranch(dir));
    if (!baseRef) return { ok: false, reason: "no default branch found (origin/HEAD, main or master); pass --diff=<ref>" };
    const baseSha = await resolveCommit(dir, baseRef);
    if (!baseSha) return { ok: false, reason: `base ref "${baseRef}" does not resolve to a commit` };

    const mb = await runGit(["-C", dir, "merge-base", "HEAD", baseSha]);
    const mergeBase = mb.exitCode === 0 && /^[0-9a-f]{40,64}$/.test(mb.stdout.trim()) ? mb.stdout.trim() : baseSha;

    const diff = await runGit([
      "-C", dir, "diff", "--name-only", "-z", "--relative", "--no-renames", "--no-ext-diff", "--no-textconv",
      "--ignore-submodules=dirty", "--diff-filter=d", mergeBase, "--",
    ], { configure: await filterOverrides(dir) });
    if (diff.exitCode !== 0) return { ok: false, reason: `git diff failed: ${diff.stderr.trim() || `exit ${diff.exitCode}`}` };
    const untracked = await runGit(["-C", dir, "ls-files", "-z", "--others", "--exclude-standard"]);
    if (untracked.exitCode !== 0) {
      return { ok: false, reason: `git ls-files failed: ${untracked.stderr.trim() || `exit ${untracked.exitCode}`}` };
    }

    const files = [...new Set([...splitZ(diff.stdout), ...splitZ(untracked.stdout)])].sort();
    return { ok: true, baseRef, mergeBase, files };
  } catch (error) {
    return { ok: false, reason: `git failed: ${error instanceof Error ? error.message : String(error)}` };
  }
}
