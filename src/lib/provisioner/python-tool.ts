import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { delimiter, join, resolve } from "node:path";
import { buildEnv } from "../base.ts";
import { pythonBinDir, pythonToolEnv, type ProvisionResult } from "./types.ts";

/**
 * Python-packaged scanners (Semgrep, zizmor) are installed at their manifest
 * pin with pipx, falling back to uv. Never via Homebrew: brew installs its
 * own latest, which would silently replace the pin.
 *
 * pipx and uv are pointed at the Aegis tool root (`<AEGIS_HOME>/bin/python`,
 * see `pythonToolEnv`), so the commands land in `<tools>/python/bin` rather
 * than `~/.local/bin`. One of pipx or uv must be installed; the install output
 * names the one that was used, and the error says so when neither is found.
 */

type AvailabilityResult = {
  available: boolean;
  version: string;
  path: string;
};

async function readStreamText(stream: ReadableStream<Uint8Array> | null | undefined): Promise<string> {
  if (!stream) {
    return "";
  }

  return new Response(stream).text();
}

async function spawnCommand(argv: string[], extraEnv?: Record<string, string>): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn(argv, {
    env: { ...buildEnv(), ...ownSemgrepPathEnv(argv[0]), ...extraEnv },
    stdout: "pipe",
    stderr: "pipe",
  });

  const exitCode = await proc.exited;
  const [stdout, stderr] = await Promise.all([readStreamText(proc.stdout), readStreamText(proc.stderr)]);

  return { exitCode, stdout: stdout.trim(), stderr: stderr.trim() };
}

/** `"zizmor 1.33.1"` → `"1.33.1"`; `"1.158.0"` stays as is. */
export function extractVersion(output: string): string {
  const match = output.match(/\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?/);
  return match?.[0] ?? output.trim();
}

/** The copy Aegis installed under the tool root, when there is one. */
export function aegisPythonToolPath(name: string): string | null {
  const local = join(pythonBinDir(), name);
  return existsSync(local) ? local : null;
}

/**
 * PATH for a command, with Aegis's own folder first when the command is the
 * Semgrep that Aegis installed. That `semgrep` adds its folder at the end of
 * PATH and then starts the first `pysemgrep` it finds, so another Semgrep
 * earlier on PATH (Homebrew's, for example) would run instead. Empty for every
 * other command, a Semgrep the user installed included.
 */
export function ownSemgrepPathEnv(command: string | undefined, path = process.env.PATH): { PATH?: string } {
  if (command !== join(pythonBinDir(), "semgrep")) return {};
  // Absolute, because a relative entry would be looked up in the scanned
  // project. A folder with the delimiter in its name cannot be put on PATH.
  const dir = resolve(pythonBinDir());
  if (dir.includes(delimiter)) return {};
  // No trailing delimiter when PATH is empty: it would mean the current directory.
  return { PATH: path ? `${dir}${delimiter}${path}` : dir };
}

async function whichTool(name: string): Promise<string> {
  const result = await spawnCommand(["which", name]);
  return result.exitCode === 0 ? result.stdout : "";
}

/** The Aegis-installed copy first, then `PATH`. */
async function locateTool(name: string): Promise<string> {
  return aegisPythonToolPath(name) ?? (await whichTool(name));
}

export async function isPythonToolAvailable(name: string): Promise<AvailabilityResult> {
  const local = aegisPythonToolPath(name);
  const path = local ?? (await whichTool(name));
  if (!path) {
    return { available: false, version: "", path: "" };
  }

  const versionResult = await spawnCommand([local ?? name, "--version"]);
  if (versionResult.exitCode !== 0 || !versionResult.stdout) {
    return { available: false, version: "", path };
  }

  return { available: true, version: extractVersion(versionResult.stdout), path };
}

const MISSING = 127;

export async function provisionPythonTool(name: string, version: string): Promise<ProvisionResult> {
  const available = await isPythonToolAvailable(name);
  if (available.available && available.version === version) {
    return { success: true, toolPath: available.path, via: "already installed at the pin" };
  }

  const env = pythonToolEnv();
  await mkdir(env.PIPX_BIN_DIR!, { recursive: true, mode: 0o700 }).catch(() => {});
  const spec = `${name}==${version}`;
  const attempt = (argv: string[]) =>
    spawnCommand(argv, env).catch((e: unknown) => ({
      exitCode: MISSING,
      stdout: "",
      stderr: e instanceof Error ? e.message : String(e),
    }));

  // Without --force, pipx keeps an older version that is already installed and
  // still exits 0. PIPX_HOME is Aegis's own, so no other pipx tool is touched.
  const pipx = await attempt(["pipx", "install", "--force", spec]);
  if (pipx.exitCode === 0) {
    return { success: true, toolPath: (await locateTool(name)) || name, via: `pipx install ${spec}` };
  }

  const uv = await attempt(["uv", "tool", "install", spec]);
  if (uv.exitCode === 0) {
    return { success: true, toolPath: (await locateTool(name)) || name, via: `uv tool install ${spec}` };
  }

  if (pipx.exitCode === MISSING && uv.exitCode === MISSING) {
    return {
      success: false,
      toolPath: "",
      error: `${name} needs pipx or uv to install, and neither was found on PATH. Install uv (https://docs.astral.sh/uv/getting-started/installation/) or pipx (https://pipx.pypa.io/), then run aegis tools install ${name} again.`,
    };
  }

  const errors = [pipx.stderr, uv.stderr].filter(Boolean).join("\n");
  const suffix = errors ? `\n${errors}` : "";

  return {
    success: false,
    toolPath: "",
    error: `Could not install ${spec} with pipx or uv. Install one of them, or run: pipx install ${spec}${suffix}`,
  };
}
