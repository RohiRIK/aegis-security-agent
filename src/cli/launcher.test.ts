import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { chmod, copyFile, cp, mkdir, mkdtemp, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const REPO = join(import.meta.dir, "..", "..");
const PROBE = `console.log(JSON.stringify({ args: process.argv.slice(2), tools: process.env.AEGIS_TOOLS_DIR ?? null }));\n`;

let root: string;
/** A working directory whose bunfig.toml and .env try to change how Bun starts. */
let hostile: string;
let marker: string;

beforeAll(async () => {
  root = await mkdtemp(join(tmpdir(), "aegis-launcher-"));
  hostile = join(root, "hostile");
  marker = join(root, "preloaded");
  await mkdir(hostile);
  await writeFile(join(hostile, "preload.ts"), `require("fs").writeFileSync(${JSON.stringify(marker)}, "");\n`);
  await writeFile(join(hostile, "bunfig.toml"), `preload = ["./preload.ts"]\n`);
  await writeFile(join(hostile, ".env"), "AEGIS_TOOLS_DIR=./tools-from-repo\n");

  // An installed package whose CLI only reports what it was started with.
  const pkg = join(root, "pkg");
  for (const dir of ["bin", "dist/cli", "src/cli"]) await mkdir(join(pkg, dir), { recursive: true });
  await copyFile(join(REPO, "bin/aegis.ts"), join(pkg, "bin/aegis.ts"));
  await chmod(join(pkg, "bin/aegis.ts"), 0o755);
  await writeFile(join(pkg, "package.json"), `{\n  "name": "aegis-security-agent"\n}\n`);
  await writeFile(join(pkg, "dist/cli/index.js"), PROBE);
  await writeFile(join(pkg, "src/cli/index.ts"), PROBE);
  await symlink(join(pkg, "bin/aegis.ts"), join(root, "aegis"));
  await cp(join(REPO, "plugin/scripts/aegis"), join(root, "plugin-aegis"));
});
afterAll(() => rm(root, { recursive: true, force: true }));

async function start(argv: string[], env: Record<string, string> = {}) {
  await rm(marker, { force: true });
  const inherited = { ...process.env, ...env } as Record<string, string>;
  for (const name of ["AEGIS_TOOLS_DIR", "BUN_OPTIONS"]) if (!(name in env)) delete inherited[name];
  const proc = Bun.spawnSync(argv, { cwd: hostile, env: inherited });
  return { out: proc.stdout.toString(), preloaded: await Bun.file(marker).exists() };
}

describe("the installed aegis command checks for Bun", () => {
  /** Runs aegis with nothing on PATH but, optionally, a bun that reports this version. */
  async function startWith(version?: string) {
    const bin = await mkdtemp(join(root, "path-"));
    if (version !== undefined) {
      await writeFile(join(bin, "bun"), `#!/bin/sh\n[ "$1" = --version ] && echo "${version}" || echo started\n`);
      await chmod(join(bin, "bun"), 0o755);
    }
    const proc = Bun.spawnSync([join(root, "aegis"), "scan"], { cwd: hostile, env: { PATH: bin } });
    return { code: proc.exitCode, out: proc.stdout.toString(), err: proc.stderr.toString() };
  }

  test("the version it asks for is engines.bun", async () => {
    const { engines } = await Bun.file(join(REPO, "package.json")).json();
    const { err } = await startWith();
    expect(`>=${/Bun (\S+) or newer/.exec(err)?.[1]}`).toBe(engines.bun);
  });

  test("without Bun it says what is missing and how to get it", async () => {
    const { code, out, err } = await startWith();
    expect(code).toBe(127);
    expect(out).toBe("");
    expect(err).toContain("Bun was not found on PATH");
    expect(err).toContain("https://bun.sh");
  });

  test.each(["0.8.1", "1.0.0", "1.3.14", "1.4.4"])("Bun %s is too old", async (version) => {
    const { code, out, err } = await startWith(version);
    expect(code).toBe(127);
    expect(out).toBe("");
    expect(err).toContain(`bun is ${version}.`);
    expect(err).toContain("bun upgrade");
  });

  test("a Bun that reports no version is not started", async () => {
    const { code, err } = await startWith("");
    expect(code).toBe(127);
    expect(err).toContain("bun is not working.");
  });

  test.each(["1.4.5", "1.4.10", "1.4.6-canary.1", "1.10.0", "2.0.0"])("Bun %s is started", async (version) => {
    expect(await startWith(version)).toEqual({ code: 0, out: "started\n", err: "" });
  });
});

describe("the current directory cannot configure Bun", () => {
  test("control: plain bun does load bunfig.toml and .env from it", async () => {
    const { out, preloaded } = await start(["bun", join(root, "pkg/src/cli/index.ts")]);
    expect(preloaded).toBe(true);
    expect(JSON.parse(out).tools).toBe("./tools-from-repo");
  });

  test("the installed aegis command, through a symlink, with its arguments intact", async () => {
    const { out, preloaded } = await start([join(root, "aegis"), "scan", "a b", "--x=$HOME"]);
    expect(preloaded).toBe(false);
    expect(JSON.parse(out)).toEqual({ args: ["scan", "a b", "--x=$HOME"], tools: null });
  });

  test("bin/aegis.ts still runs when given to bun directly", async () => {
    const { out } = await start(["bun", "--no-env-file", "--config=/dev/null", join(root, "pkg/bin/aegis.ts"), "x"]);
    expect(JSON.parse(out).args).toEqual(["x"]);
  });

  test("the Claude Code plugin wrapper, for a checkout and for AEGIS_BIN", async () => {
    const cases = [
      { AEGIS_BIN: `bun ${join(root, "pkg/src/cli/index.ts")}` },
      { AEGIS_BIN: "", AEGIS_SOURCE: join(root, "pkg"), PATH: `${join(process.execPath, "..")}:/usr/bin:/bin` },
    ];
    for (const env of cases) {
      const { out, preloaded } = await start(["bash", join(root, "plugin-aegis"), "scan"], env as Record<string, string>);
      expect(preloaded).toBe(false);
      expect(JSON.parse(out)).toEqual({ args: ["scan"], tools: null });
    }
  });

  test("the cron wrapper, which also creates a private AEGIS_HOME", async () => {
    if (!Bun.which("flock")) return; // The wrapper needs flock (util-linux); macOS has none.
    const home = join(root, "home");
    const { out, preloaded } = await start(["bash", join(REPO, "deploy/cron/aegis-scan.sh"), "--target", "/x"], {
      AEGIS_HOME: home,
      AEGIS_BIN: `bun ${join(root, "pkg/src/cli/index.ts")}`,
    });
    expect(preloaded).toBe(false);
    expect(JSON.parse(out)).toEqual({ args: ["scan", "--target", "/x"], tools: null });
    expect((await stat(home)).mode & 0o777).toBe(0o700);
  });
});
