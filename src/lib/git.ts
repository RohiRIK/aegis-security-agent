import { runTrackedCommandCapture } from "./scanner.ts";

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
 */
export function safeGitEnv(extra?: Record<string, string | undefined>): Record<string, string | undefined> {
  return {
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_TERMINAL_PROMPT: "0",
    GIT_DIR: undefined,
    GIT_WORK_TREE: undefined,
    GIT_CONFIG: undefined,
    ...extra,
  };
}

/** Runs `git <args>` with {@link gitArgv} and {@link safeGitEnv}, process-group tracked. */
export async function runGit(
  args: string[],
  options?: { cwd?: string },
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return runTrackedCommandCapture(gitArgv(...args), { cwd: options?.cwd, env: safeGitEnv() });
}
