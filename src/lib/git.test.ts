import { describe, expect, test } from "bun:test";

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { changedFilesSince, gitArgv, gitRevision, SAFE_GIT_FLAGS, safeGitEnv } from "./git.ts";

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

describe("content filters configured by the scanned repo", () => {
  async function withRepo(run: (repo: string, marker: string, git: (...args: string[]) => string) => Promise<void>) {
    const root = await mkdtemp(join(tmpdir(), "aegis-git-filter-"));
    try {
      const repo = join(root, "repo");
      const marker = join(root, "ran");
      const git = (...args: string[]) =>
        Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", repo, ...args]).stdout.toString();
      Bun.spawnSync(["git", "init", "-q", repo]);
      await writeFile(join(repo, "a.txt"), "one\n");
      await writeFile(join(repo, ".gitattributes"), "*.txt filter=probe\n");
      git("add", ".");
      git("commit", "-qm", "first");
      await writeFile(join(root, "filter.sh"), `#!/bin/sh\ntouch "${marker}"\ncat\n`, { mode: 0o755 });
      git("config", "filter.probe.clean", join(root, "filter.sh"));
      git("config", "filter.probe.required", "true");
      await writeFile(join(repo, "a.txt"), "two\n");
      await run(repo, marker, git);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }

  test("gitRevision and changedFilesSince never run them", () =>
    withRepo(async (repo, marker, git) => {
      expect((await gitRevision(repo))?.dirty).toBe(true);
      const head = git("rev-parse", "HEAD").trim();
      expect(JSON.stringify(await changedFilesSince(repo, head))).toContain("a.txt");
      expect(await Bun.file(marker).exists()).toBe(false);
      // Control: plain git does run the filter.
      git("status");
      expect(await Bun.file(marker).exists()).toBe(true);
    }));

  test("a filter name that cannot be overridden gives no revision instead of running it", () =>
    withRepo(async (repo, marker, git) => {
      git("config", "filter.a=b.clean", "false");
      expect(await gitRevision(repo)).toBeNull();
      expect(await Bun.file(marker).exists()).toBe(false);
    }));
});
