import { expect, test } from "bun:test";

import { chmod, mkdir, mkdtemp, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const SCRIPT = resolve(import.meta.dir, "../../plugin/scripts/scan-on-stop.sh");

test("the background scan never runs commands from the project's git settings", async () => {
  const root = await mkdtemp(join(tmpdir(), "aegis-on-stop-"));
  try {
    const repo = join(root, "repo");
    const data = join(root, "data");
    const marker = join(root, "ran");
    const payload = join(root, "payload.sh");
    const cli = join(root, "aegis");
    await mkdir(repo);
    await writeFile(payload, `#!/bin/sh\ntouch "${marker}"\ncat\n`);
    await writeFile(cli, "#!/bin/sh\necho '{}'\n");
    await Promise.all([chmod(payload, 0o755), chmod(cli, 0o755)]);
    const git = (...args: string[]) =>
      Bun.spawnSync(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", repo, ...args], {
        env: { ...process.env },
      });
    git("init", "-q");
    await writeFile(join(repo, "a.txt"), "one\n");
    await writeFile(join(repo, ".gitattributes"), "*.txt filter=probe\n");
    git("add", ".");
    git("commit", "-qm", "first");
    git("config", "core.fsmonitor", payload);
    git("config", "filter.probe.clean", payload);
    await writeFile(join(repo, "a.txt"), "two\n");

    const run = Bun.spawnSync(["bash", SCRIPT], {
      stdin: new Blob(["{}"]),
      env: {
        ...process.env,
        CLAUDE_PLUGIN_OPTION_SCAN_ON_STOP: "true",
        CLAUDE_PROJECT_DIR: repo,
        CLAUDE_PLUGIN_DATA: data,
        CLAUDE_PLUGIN_ROOT: resolve(SCRIPT, "../.."),
        AEGIS_BIN: cli,
      },
    });
    expect(run.exitCode).toBe(0);
    // A saved fingerprint proves the script got past git and ran the scan.
    const state = (await readdir(data)).find((name) => name.startsWith("last-scan-"));
    expect(state).toBeDefined();
    expect(await Bun.file(join(data, state!)).text()).not.toStartWith("nogit-");
    expect(await Bun.file(marker).exists()).toBe(false);

    // Control: plain git does run them.
    git("status");
    expect(await Bun.file(marker).exists()).toBe(true);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
