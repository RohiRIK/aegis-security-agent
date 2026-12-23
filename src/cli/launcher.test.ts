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
