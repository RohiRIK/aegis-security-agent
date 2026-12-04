import { buildEnv } from "../base.ts";
import type { ProvisionResult } from "./types.ts";

/**
 * Python-packaged scanners (Semgrep, zizmor) are installed at their manifest
 * pin with pipx, falling back to uv. Never via Homebrew: brew installs its
 * own latest, which would silently replace the pin.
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

async function spawnCommand(argv: string[]): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const proc = Bun.spawn(argv, {
    env: buildEnv(),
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

async function whichTool(name: string): Promise<string> {
  const result = await spawnCommand(["which", name]);
  return result.exitCode === 0 ? result.stdout : "";
}

export async function isPythonToolAvailable(name: string): Promise<AvailabilityResult> {
  const path = await whichTool(name);
  if (!path) {
    return { available: false, version: "", path: "" };
  }

  const versionResult = await spawnCommand([name, "--version"]);
  if (versionResult.exitCode !== 0 || !versionResult.stdout) {
    return { available: false, version: "", path };
  }

  return { available: true, version: extractVersion(versionResult.stdout), path };
}

export async function provisionPythonTool(name: string, version: string): Promise<ProvisionResult> {
  const available = await isPythonToolAvailable(name);
  if (available.available && available.version === version) {
    return { success: true, toolPath: available.path };
  }

  const pipx = await spawnCommand(["pipx", "install", `${name}==${version}`]).catch((e: unknown) => ({
    exitCode: 127,
    stdout: "",
    stderr: e instanceof Error ? e.message : String(e),
  }));
  if (pipx.exitCode === 0) {
    const installedPath = await whichTool(name);
    return { success: true, toolPath: installedPath || name };
  }

  const uv = await spawnCommand(["uv", "tool", "install", `${name}==${version}`]).catch((e: unknown) => ({
    exitCode: 127,
    stdout: "",
    stderr: e instanceof Error ? e.message : String(e),
  }));
  if (uv.exitCode === 0) {
    const installedPath = await whichTool(name);
    return { success: true, toolPath: installedPath || name };
  }

  const errors = [pipx.stderr, uv.stderr].filter(Boolean).join("\n");
  const suffix = errors ? `\n${errors}` : "";

  return {
    success: false,
    toolPath: "",
    error: `Could not install ${name}==${version} with pipx or uv. Install one of them, or run: pipx install ${name}==${version}${suffix}`,
  };
}
