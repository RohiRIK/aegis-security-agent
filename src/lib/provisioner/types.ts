import { homedir } from "node:os";
import { join } from "node:path";

/** Tools `aegis tools` provisions at a manifest pin. */
export type ScannerName = "trivy" | "trufflehog" | "semgrep" | "zizmor";

export type Platform = "darwin-arm64" | "darwin-x64" | "linux-arm64" | "linux-x64";

export type ToolState = "installed" | "not_installed" | "outdated" | "system" | "unavailable";

export type ToolInfo = {
  name: ScannerName;
  state: ToolState;
  version: string;
  path: string;
  source: "provisioned" | "system" | "none";
};

export type PlatformEntry = {
  url: string;
  sha256: string;
  binaryName: string;
};

export type BinaryManifestEntry = {
  version: string;
  kind: "binary";
  platforms: Record<Platform, PlatformEntry>;
  checksumUrl?: string;
};

export type PythonToolManifestEntry = {
  version: string;
  kind: "python-tool";
  commands: string[];
};

export type ManifestEntry = BinaryManifestEntry | PythonToolManifestEntry;

export type ScannersManifest = {
  $schema?: string;
  scanners: Record<string, ManifestEntry>;
};

export type ProvisionResult = {
  success: boolean;
  toolPath: string;
  error?: string;
  /** How the tool was installed or found (`uv tool install semgrep==1.158.0`, `already installed`), for the install output. */
  via?: string;
  /** Older copies of the tool found after a successful install; absent when there were none. */
  olderCopies?: OlderCopiesCleanup;
};

/** Versions of older copies that were deleted, and those left in place with the reason. */
export type OlderCopiesCleanup = {
  removed: string[];
  kept: { version: string; reason: string }[];
};

/** Default tool root when neither AEGIS_TOOLS_DIR nor AEGIS_HOME is set. */
export const TOOLS_DIR_DEFAULT = join(homedir(), ".aegis", "bin");

/** The Aegis home (`AEGIS_HOME`, default `~/.aegis`); the catalog lives here too. */
export function aegisHomeDir(): string {
  return process.env.AEGIS_HOME?.trim() || join(homedir(), ".aegis");
}

/**
 * Root for every tool Aegis installs: `AEGIS_TOOLS_DIR` when set, otherwise
 * `<AEGIS_HOME>/bin` (`~/.aegis/bin`), so one `AEGIS_HOME` holds the catalog and
 * the tools.
 */
export function getToolsDir(): string {
  return process.env.AEGIS_TOOLS_DIR?.trim() || join(aegisHomeDir(), "bin");
}

/** Where pipx / uv put the Semgrep and zizmor commands Aegis installs: `<tools>/python/bin`. */
export function pythonBinDir(): string {
  return join(getToolsDir(), "python", "bin");
}

/**
 * Environment that points pipx and uv at the Aegis tool root instead of
 * `~/.local`: their virtualenvs go under `<tools>/python/{pipx,uv}` and the
 * commands into {@link pythonBinDir}.
 */
export function pythonToolEnv(): Record<string, string> {
  const root = join(getToolsDir(), "python");
  return {
    PIPX_HOME: join(root, "pipx"),
    PIPX_BIN_DIR: join(root, "bin"),
    UV_TOOL_DIR: join(root, "uv"),
    UV_TOOL_BIN_DIR: join(root, "bin"),
  };
}
