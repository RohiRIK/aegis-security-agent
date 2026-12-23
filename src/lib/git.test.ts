import { describe, expect, test } from "bun:test";

import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { changedFilesSince, gitArgv, gitRevision, runGit, SAFE_GIT_FLAGS, safeGitEnv } from "./git.ts";
import { gitGuardEnv } from "./scanner.ts";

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
    expect(env.GIT_NO_LAZY_FETCH).toBe("1");
    expect(env.GIT_ALLOW_PROTOCOL).toBe("");
  });
});

test("a missing object in a partial clone never starts the repo's own fetch command", async () => {
  const root = await mkdtemp(join(tmpdir(), "aegis-git-lazy-"));
  try {
    const repo = join(root, "repo");
    const marker = join(root, "ran");
    const git = (...args: string[]) =>
      Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", repo, ...args], {
        env: { ...process.env },
      }).stdout.toString().trim();
    Bun.spawnSync(["git", "init", "-q", repo]);
    await writeFile(join(repo, "a.txt"), "one\n");
    git("add", ".");
    git("commit", "-qm", "first");
    const tree = git("rev-parse", "HEAD^{tree}");
    const payload = join(root, "payload.sh");
    await writeFile(payload, `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 });
    git("config", "core.repositoryformatversion", "1");
    git("config", "extensions.partialClone", "origin");
    git("config", "remote.origin.promisor", "true");
    git("config", "remote.origin.url", `ext::${payload}`);
    git("config", "protocol.ext.allow", "always");
    await rm(join(repo, ".git", "objects", tree.slice(0, 2), tree.slice(2)));

    await gitRevision(repo);
    await changedFilesSince(repo, "HEAD");
    // The same settings, as an external scanner's own git call gets them.
    Bun.spawnSync(["git", "-C", repo, "status"], { env: { ...process.env, ...gitGuardEnv() } });
    expect(await Bun.file(marker).exists()).toBe(false);
    // Control: plain git does run the command.
    git("status");
    expect(await Bun.file(marker).exists()).toBe(true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("only a clone may use the network", async () => {
  const root = await mkdtemp(join(tmpdir(), "aegis-git-clone-"));
  try {
    // Port 1 refuses at once: the message shows whether git tried the transport.
    const url = "http://127.0.0.1:1/r.git";
    expect((await runGit(["clone", url, join(root, "a")])).stderr).toContain("not allowed");
    const allowed = await runGit(["clone", url, join(root, "b")], { clone: true });
    expect(allowed.exitCode).not.toBe(0);
    expect(allowed.stderr).not.toContain("not allowed");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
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
