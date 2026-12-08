import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { chmod, mkdir, mkdtemp, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { assertPrivateDirectory, ensurePrivateDirectory } from "./private-dir.ts";
import { writeReportCatalog } from "../report/catalog.ts";
import { versionLine, sourceCommit } from "./build-info.ts";
import { getToolsDir, pythonBinDir, pythonToolEnv } from "./provisioner/types.ts";
import { getToolPath } from "./provisioner/platform.ts";
import { prepareToolsDir, unpinnedInstallHint } from "./provisioner/manager.ts";
import { provisionPythonTool } from "./provisioner/python-tool.ts";
import { optionalInstallHint, optionalToolHint } from "../core/optional-tools.ts";
import { runGit } from "./git.ts";

const mode = async (p: string) => (await stat(p)).mode & 0o777;
let tmp: string;
const saved = { home: process.env.AEGIS_HOME, tools: process.env.AEGIS_TOOLS_DIR };

beforeEach(async () => {
  tmp = await mkdtemp(join(tmpdir(), "aegis-first-run-"));
});
afterEach(async () => {
  if (saved.home === undefined) delete process.env.AEGIS_HOME; else process.env.AEGIS_HOME = saved.home;
  if (saved.tools === undefined) delete process.env.AEGIS_TOOLS_DIR; else process.env.AEGIS_TOOLS_DIR = saved.tools;
  await rm(tmp, { recursive: true, force: true });
});

describe("catalog privacy (item 1)", () => {
  test("a missing catalog root is created at 0700, parents too", async () => {
    const root = join(tmp, "a", "b", "home");
    await ensurePrivateDirectory(root);
    expect(await mode(root)).toBe(0o700);
    expect(await mode(join(tmp, "a"))).toBe(0o700);
  });

  test("an empty folder made with a plain mkdir (0755) is tightened, and the caller is told", async () => {
    const root = join(tmp, "home");
    await mkdir(root);
    await chmod(root, 0o755);
    const told: string[] = [];
    await ensurePrivateDirectory(root, { onTightened: (p, old) => told.push(`${p} ${old}`) });
    expect(await mode(root)).toBe(0o700);
    expect(told).toEqual([`${root} 0755`]);
  });

  test("a non-empty 0755 folder is never chmod-ed; the error names the folder and the mode it needs", async () => {
    const root = join(tmp, "home");
    await mkdir(root);
    await writeFile(join(root, "someone-elses-file"), "x");
    await chmod(root, 0o755);
    const error = await ensurePrivateDirectory(root).then(() => null, (e: Error) => e);
    expect(error?.message).toContain(root);
    expect(error?.message).toContain("mode 0755");
    expect(error?.message).toContain("needs mode 0700");
    expect(error?.message).toContain(`chmod 700 ${root}`);
    expect(await mode(root)).toBe(0o755);
  });

  test("a symlinked catalog root is refused, not followed", async () => {
    const real = join(tmp, "real");
    await mkdir(real, { mode: 0o700 });
    const link = join(tmp, "link");
    await symlink(real, link);
    await expect(assertPrivateDirectory(link)).rejects.toThrow(/symlink.*0700/);
  });

  test("writeReportCatalog works on a fresh plain-mkdir AEGIS_HOME and rejects a non-empty open one", async () => {
    const fresh = join(tmp, "fresh");
    await mkdir(fresh);
    await chmod(fresh, 0o755);
    const artifacts = { html: "", sarif: {}, summary: {}, json: { schema: "aegis/v2", findings: [], tools: [] } };
    const dir = await writeReportCatalog({ repo: "demo", date: "2026-12-08", runId: "100000" }, artifacts, { root: fresh, onTightened: () => {} });
    expect(dir).toBe(join(fresh, "demo", "2026-12-08", "100000"));
    expect(await mode(fresh)).toBe(0o700);
    await chmod(fresh, 0o750);
    await expect(writeReportCatalog({ repo: "demo", date: "2026-12-08", runId: "110000" }, artifacts, { root: fresh })).rejects.toThrow(`catalog directory ${fresh} is not private (mode 0750); Aegis needs mode 0700`);
  });
});

describe("version with commit (item 2)", () => {
  test("outside git the line says the commit is unknown", async () => {
    expect(await versionLine("1.2.3", tmp)).toBe("1.2.3 (commit unknown)");
  });

  test("a source checkout of its own reports its short commit", async () => {
    const repo = join(tmp, "src-checkout");
    await mkdir(repo);
    await runGit(["-C", repo, "init", "-q"]);
    await writeFile(join(repo, "f"), "x");
    await runGit(["-C", repo, "add", "f"]);
    await runGit(["-C", repo, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "init"]);
    const sha = (await runGit(["-C", repo, "rev-parse", "--short=7", "HEAD"])).stdout.trim();
    expect(await versionLine("1.2.3", repo)).toBe(`1.2.3 (${sha})`);
    // A copy inside another repository must not report that repository's commit.
    const nested = join(repo, "node_modules", "aegis");
    await mkdir(nested, { recursive: true });
    expect(await sourceCommit(nested)).toBeUndefined();
  });

  test("aegis --version prints the version and a commit or 'commit unknown'", async () => {
    const proc = Bun.spawn([process.execPath, join(import.meta.dir, "..", "cli", "index.ts"), "--version"], { stdout: "pipe", stderr: "pipe" });
    const out = (await new Response(proc.stdout).text()).trim();
    expect(await proc.exited).toBe(0);
    expect(out).toMatch(/^\d+\.\d+\.\d+ \((?:[0-9a-f]{7}|commit unknown)\)$/);
  });

  test("a bundle built with the commit define reports that commit even outside git", async () => {
    const out = join(tmp, "bundle");
    const build = Bun.spawnSync([process.execPath, "build", join(import.meta.dir, "..", "cli", "index.ts"), "--outdir", out, "--target", "bun", "--define", 'AEGIS_BUILD_COMMIT="1234abc"']);
    expect(build.exitCode).toBe(0);
    const run = Bun.spawnSync([process.execPath, join(out, "index.js"), "--version"], { cwd: tmp });
    expect(run.stdout.toString().trim()).toMatch(/ \(1234abc\)$/);
  }, 30_000);
});

describe("tool directory under AEGIS_HOME (item 3)", () => {
  test("tools default to <AEGIS_HOME>/bin; AEGIS_TOOLS_DIR still wins", () => {
    delete process.env.AEGIS_TOOLS_DIR;
    process.env.AEGIS_HOME = join(tmp, "home");
    expect(getToolsDir()).toBe(join(tmp, "home", "bin"));
    expect(getToolPath("trivy", "0.70.0", "linux-x64")).toBe(`${join(tmp, "home", "bin", "trivy", "0.70.0", "linux-x64")}/`);
    expect(pythonBinDir()).toBe(join(tmp, "home", "bin", "python", "bin"));
    expect(pythonToolEnv()).toEqual({
      PIPX_HOME: join(tmp, "home", "bin", "python", "pipx"),
      PIPX_BIN_DIR: join(tmp, "home", "bin", "python", "bin"),
      UV_TOOL_DIR: join(tmp, "home", "bin", "python", "uv"),
      UV_TOOL_BIN_DIR: join(tmp, "home", "bin", "python", "bin"),
    });
    process.env.AEGIS_TOOLS_DIR = join(tmp, "elsewhere");
    expect(getToolsDir()).toBe(join(tmp, "elsewhere"));
  });

  test("a first tools install creates AEGIS_HOME at 0700, so the first scan is not refused", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    process.env.AEGIS_HOME = join(tmp, "home");
    await prepareToolsDir();
    expect(await mode(join(tmp, "home"))).toBe(0o700);
    expect(await mode(join(tmp, "home", "bin"))).toBe(0o700);
  });

  test("a 0755 AEGIS_HOME that only holds the tool directory bin is tightened, with a stderr notice", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(join(home, "bin", "trivy"), { recursive: true });
    await chmod(home, 0o755);
    const written: string[] = [];
    const spy = spyOn(process.stderr, "write").mockImplementation(((chunk: string | Uint8Array) => { written.push(String(chunk)); return true; }) as typeof process.stderr.write);
    try {
      await prepareToolsDir();
    } finally {
      spy.mockRestore();
    }
    expect(await mode(home)).toBe(0o700);
    expect(written.join("")).toContain(`Made the Aegis home ${home} private (mode 0755 -> 0700)`);
  });

  test("a 0755 AEGIS_HOME with anything besides bin is still refused, and not chmod-ed", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(join(home, "bin"), { recursive: true });
    await writeFile(join(home, "notes.txt"), "x");
    await chmod(home, 0o755);
    const error = await prepareToolsDir().then(() => null, (e: Error) => e);
    expect(error?.message).toContain(`${home} is not private (mode 0755)`);
    expect(await mode(home)).toBe(0o755);
  });

  test("a 0777 AEGIS_HOME that holds only bin is refused and left untouched", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(join(home, "bin"), { recursive: true });
    await chmod(home, 0o777);
    const error = await prepareToolsDir().then(() => null, (e: Error) => e);
    expect(error?.message).toContain(`${home} is not private (mode 0777)`);
    expect(error?.message).toContain(`chmod 700 ${home}`);
    expect(await mode(home)).toBe(0o777);
  });

  test("a 0755 AEGIS_HOME whose bin is 0777 is refused and left untouched", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(join(home, "bin"), { recursive: true });
    await chmod(join(home, "bin"), 0o777);
    await chmod(home, 0o755);
    await expect(prepareToolsDir()).rejects.toThrow(`${home} is not private (mode 0755)`);
    expect(await mode(home)).toBe(0o755);
    expect(await mode(join(home, "bin"))).toBe(0o777);
  });

  test("a 0755 AEGIS_HOME with a 0755 bin is tightened", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(join(home, "bin"), { recursive: true });
    await chmod(join(home, "bin"), 0o755);
    await chmod(home, 0o755);
    await prepareToolsDir();
    expect(await mode(home)).toBe(0o700);
  });

  test("an empty 0777 AEGIS_HOME is still tightened (no entries to adopt)", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    await mkdir(home);
    await chmod(home, 0o777);
    await prepareToolsDir();
    expect(await mode(home)).toBe(0o700);
  });

  test("a catalog write accepts a bin-only 0755 root only for the default AEGIS_HOME with AEGIS_TOOLS_DIR unset", async () => {
    const artifacts = { html: "", sarif: {}, summary: {}, json: { schema: "aegis/v2", findings: [], tools: [] } };
    const mk = async (name: string) => {
      const root = join(tmp, name);
      await mkdir(join(root, "bin"), { recursive: true });
      await chmod(join(root, "bin"), 0o755);
      await chmod(root, 0o755);
      return root;
    };
    // Default root, no AEGIS_TOOLS_DIR: bin is the tool directory, tightened.
    delete process.env.AEGIS_TOOLS_DIR;
    const home = await mk("home");
    process.env.AEGIS_HOME = home;
    await writeReportCatalog({ repo: "demo", date: "2026-12-08", runId: "100000" }, artifacts, { onTightened: () => {} });
    expect(await mode(home)).toBe(0o700);

    // A custom catalog root: a bin there is not known to be Aegis's.
    const custom = await mk("custom");
    await expect(writeReportCatalog({ repo: "demo", date: "2026-12-08", runId: "100001" }, artifacts, { root: custom })).rejects.toThrow(`${custom} is not private (mode 0755)`);
    expect(await mode(custom)).toBe(0o755);

    // AEGIS_TOOLS_DIR set: tools live elsewhere, so bin in AEGIS_HOME is not assumed.
    const home2 = await mk("home2");
    process.env.AEGIS_HOME = home2;
    process.env.AEGIS_TOOLS_DIR = join(tmp, "elsewhere");
    await expect(writeReportCatalog({ repo: "demo", date: "2026-12-08", runId: "100002" }, artifacts)).rejects.toThrow(`${home2} is not private (mode 0755)`);
    expect(await mode(home2)).toBe(0o755);
  });

  test("a bin entry that is a symlink does not count as Aegis-owned", async () => {
    delete process.env.AEGIS_TOOLS_DIR;
    const home = join(tmp, "home");
    process.env.AEGIS_HOME = home;
    const real = join(tmp, "real-bin");
    await mkdir(real);
    await mkdir(home);
    await symlink(real, join(home, "bin"));
    await chmod(home, 0o755);
    await expect(prepareToolsDir()).rejects.toThrow(/is not private \(mode 0755\)/);
    expect(await mode(home)).toBe(0o755);
  });

  test("the symlink refusal says how to fix it", async () => {
    const real = join(tmp, "real");
    await mkdir(real, { mode: 0o700 });
    const link = join(tmp, "link");
    await symlink(real, link);
    const error = await assertPrivateDirectory(link).then(() => null, (e: Error) => e);
    expect(error?.message).toContain(`AEGIS_HOME=$(realpath ${link})`);
    expect(error?.message).toContain("replacing the link with a directory");
  });

  test("pipx/uv run with the Aegis tool env, and the result says which installer was used", async () => {
    process.env.AEGIS_TOOLS_DIR = join(tmp, "tools");
    const calls: { cmd: string; env: Record<string, string> }[] = [];
    const spawn = spyOn(Bun, "spawn").mockImplementation(((cmd: string[], opts: { env: Record<string, string> }) => {
      const command = cmd.join(" ");
      calls.push({ cmd: command, env: opts.env });
      const code = command.startsWith("uv tool install") ? 0 : 1;
      return { exited: Promise.resolve(code), stdout: new Response("").body, stderr: new Response(command.startsWith("pipx") ? "pipx failed" : "").body, kill() {} };
    }) as never);
    try {
      const result = await provisionPythonTool("zizmor", "1.33.1");
      expect(result.success).toBe(true);
      expect(result.via).toBe("uv tool install zizmor==1.33.1");
      const uv = calls.find((c) => c.cmd.startsWith("uv tool install"))!;
      expect(uv.env.UV_TOOL_BIN_DIR).toBe(join(tmp, "tools", "python", "bin"));
      expect(calls.find((c) => c.cmd.startsWith("pipx install"))!.env.PIPX_BIN_DIR).toBe(join(tmp, "tools", "python", "bin"));
    } finally {
      spawn.mockRestore();
    }
  });

  test("with neither pipx nor uv, the error names both and how to get one", async () => {
    process.env.AEGIS_TOOLS_DIR = join(tmp, "tools");
    const spawn = spyOn(Bun, "spawn").mockImplementation(((cmd: string[]) => {
      if (cmd[0] === "which") return { exited: Promise.resolve(1), stdout: new Response("").body, stderr: new Response("").body, kill() {} };
      throw new Error(`Executable not found in $PATH: "${cmd[0]}"`);
    }) as never);
    try {
      const result = await provisionPythonTool("semgrep", "1.158.0");
      expect(result.success).toBe(false);
      expect(result.error).toContain("needs pipx or uv");
      expect(result.error).toContain("https://docs.astral.sh/uv/");
    } finally {
      spawn.mockRestore();
    }
  });
});

describe("OS-correct install hints (item 4)", () => {
  test("gitleaks: brew only on macOS; a release download on Linux", () => {
    expect(optionalToolHint("gitleaks", "darwin")).toBe("brew install gitleaks");
    expect(optionalToolHint("gitleaks", "linux")).not.toContain("brew");
    expect(optionalToolHint("gitleaks", "linux")).toContain("github.com/gitleaks/gitleaks/releases");
    expect(optionalInstallHint("njsscan", "linux")).toBe("optional: pipx install njsscan (or: uv tool install njsscan) (not provisioned by aegis tools)");
  });

  test("a failed pinned download suggests brew only on macOS", () => {
    expect(unpinnedInstallHint("trivy", "darwin")).toBe("brew install trivy");
    expect(unpinnedInstallHint("trivy", "linux")).not.toContain("brew");
    expect(unpinnedInstallHint("trivy", "linux")).toContain("github.com/aquasecurity/trivy/releases");
  });
});
