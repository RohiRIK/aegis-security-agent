import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { getExpectedVersion, loadManifest } from "../lib/provisioner/registry.ts";

const cli = join(import.meta.dir, "index.ts");
const PIN = getExpectedVersion(loadManifest(), "semgrep");
const OTHER = "1.0.0";

let root: string;
let repo: string;
let calls: string;
let env: Record<string, string>;

async function executable(path: string, body: string): Promise<void> {
  await mkdir(dirname(path), { recursive: true });
  await writeFile(path, `#!/bin/sh\n${body}\n`, { mode: 0o755 });
}

/**
 * Like the real package: `semgrep` adds its own folder at the end of PATH and
 * starts the first `pysemgrep` it finds, which here looks up `pysemgrep` again
 * the way a child process would.
 */
async function semgrepPair(dir: string, version: string): Promise<void> {
  await executable(join(dir, "semgrep"), `PATH="$PATH:${dir}"; export PATH\nexec pysemgrep "$@"`);
  await executable(
    join(dir, "pysemgrep"),
    `if [ "$1" = --version ]; then echo ${version}; exit 0; fi
echo "${version} $(command -v pysemgrep) fsmonitor=$GIT_CONFIG_KEY_0" >> "${calls}"
echo '{"results":[],"errors":[]}'`,
  );
}

async function run(argv: string[], cwd = repo): Promise<string> {
  const proc = Bun.spawn(argv, { cwd, env, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
  const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
  if (code !== 0) throw new Error(`${argv.join(" ")} failed ${code}: ${err}`);
  return out;
}

const aegis = (...args: string[]) => run([process.execPath, cli, ...args]);
const scannedVersion = async (...flags: string[]) =>
  JSON.parse(await aegis("scan", repo, "--scanners", "semgrep", "--no-catalog", "--summary", ...flags)).tools
    .find((t: { name: string }) => t.name === "semgrep").version as string;
const semgrepCalls = async () => (await Bun.file(calls).text()).trim().split("\n");

const toolsDir = () => join(root, "tools");
const ownDir = () => join(toolsDir(), "python", "bin");
const otherDir = () => join(root, "other");

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "aegis-own-semgrep-"));
  repo = join(root, "repo");
  calls = join(root, "calls");
  env = {
    HOME: join(root, "home"),
    AEGIS_HOME: join(root, "home", ".aegis"),
    AEGIS_TOOLS_DIR: toolsDir(),
    PATH: `${otherDir()}:/usr/bin:/bin`,
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_CONFIG_NOSYSTEM: "1",
    NO_COLOR: "1",
  };
  await semgrepPair(otherDir(), OTHER);
  await mkdir(repo);
  await writeFile(join(repo, "a.js"), "let a = 1;\n");
});

afterEach(() => rm(root, { recursive: true, force: true }));

describe("another Semgrep is first on PATH", () => {
  test("a scan and its version check run the copy Aegis installed, and so do its child processes", async () => {
    await semgrepPair(ownDir(), PIN);
    expect(await scannedVersion()).toBe(PIN);
    expect(await scannedVersion("--ignore-target-config")).toBe(PIN);
    const call = `${PIN} ${join(ownDir(), "pysemgrep")} fsmonitor=core.fsmonitor`;
    expect(await semgrepCalls()).toEqual([call, call]);
  });

  test("a diff scan runs the copy Aegis installed", async () => {
    await semgrepPair(ownDir(), PIN);
    const git = (...args: string[]) =>
      run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", ...args]);
    await git("init", "-q", "-b", "main");
    await git("add", ".");
    await git("commit", "-qm", "first");
    await writeFile(join(repo, "b.js"), "let b = 1;\n");

    expect(await scannedVersion("--diff")).toBe(PIN);
    expect((await semgrepCalls())[0]).toStartWith(`${PIN} ${ownDir()}`);
  });

  test("tools status and tools install report the pin, without a warning", async () => {
    await semgrepPair(ownDir(), PIN);
    expect(await aegis("tools", "status")).toMatch(new RegExp(`semgrep +installed +${PIN.replaceAll(".", "\\.")} `));
    const install = await aegis("tools", "install", "semgrep");
    expect(install).toContain("already installed at the pin");
    expect(install).not.toContain("warning");
  });

  test("a Semgrep the user installed still runs when Aegis has not installed one", async () => {
    expect(await scannedVersion()).toBe(OTHER);
    expect(await semgrepCalls()).toEqual([`${OTHER} ${join(otherDir(), "pysemgrep")} fsmonitor=core.fsmonitor`]);
    expect(await aegis("tools", "status")).toMatch(/semgrep +outdated +1\.0\.0 /);
  });
});
