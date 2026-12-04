import { describe, expect, test } from "bun:test";

import { gitArgv, SAFE_GIT_FLAGS, safeGitEnv } from "./git.ts";

describe("safe git invocations", () => {
  test("gitArgv prefixes every subcommand with the hardening flags", () => {
    const argv = gitArgv("-C", "/repo", "ls-files", "-z");
    expect(argv.slice(0, 1 + SAFE_GIT_FLAGS.length)).toEqual(["git", ...SAFE_GIT_FLAGS]);
    expect(argv.slice(1 + SAFE_GIT_FLAGS.length)).toEqual(["-C", "/repo", "ls-files", "-z"]);
    expect(argv).toContain("core.fsmonitor=false");
    expect(argv).toContain("core.hooksPath=/dev/null");
    expect(argv).toContain("protocol.file.allow=never");
    expect(argv).toContain("--no-optional-locks");
    expect(gitArgv("clone", "--depth", "1", "url", "dest")[1 + SAFE_GIT_FLAGS.length]).toBe("clone");
  });

  test("safeGitEnv disables prompts and clears inherited git pointers", () => {
    const env = safeGitEnv({ GIT_DIR: undefined, EXTRA: "1" });
    expect(env.GIT_CONFIG_NOSYSTEM).toBe("1");
    expect(env.GIT_TERMINAL_PROMPT).toBe("0");
    expect(env.GIT_DIR).toBeUndefined();
    expect(env.GIT_WORK_TREE).toBeUndefined();
    expect(env.GIT_CONFIG).toBeUndefined();
    expect(env.EXTRA).toBe("1");
  });
});
