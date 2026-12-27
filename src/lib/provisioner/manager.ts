import { existsSync, lstatSync, readdirSync } from "node:fs";
import { rm } from "node:fs/promises";
import { join, resolve } from "node:path";

import { buildEnv } from "../base.ts";
import * as downloaderModule from "./downloader.ts";
import * as platformModule from "./platform.ts";
import { getExpectedVersion, loadManifest, resolveToolEntry } from "./registry.ts";
import * as pythonToolModule from "./python-tool.ts";
import * as semgrepModule from "./semgrep.ts";
import { aegisHomeDir, getToolsDir, pythonBinDir, type OlderCopiesCleanup, type ProvisionResult, type ScannerName, type ToolInfo } from "./types.ts";
import { ensurePrivateDirectory } from "../private-dir.ts";
import { mkdir } from "node:fs/promises";

/** Where to get an unpinned build yourself when the pinned download fails, per OS. */
export function unpinnedInstallHint(scanner: ScannerName, platform: NodeJS.Platform = process.platform): string {
  const releases: Partial<Record<ScannerName, string>> = {
    trivy: "https://github.com/aquasecurity/trivy/releases",
    trufflehog: "https://github.com/trufflesecurity/trufflehog/releases",
  };
  if (platform === "darwin") return `brew install ${scanner}`;
  return `download a release from ${releases[scanner] ?? `the ${scanner} project`} or use your distribution's package`;
}

/**
 * Creates the tool root before an install. When it is the default
 * `<AEGIS_HOME>/bin`, `AEGIS_HOME` is created (or, when empty, tightened) at
 * 0700 first: the catalog shares that directory and refuses one that others
 * can read, so a first `aegis tools install` must not leave it at 0755. An
 * existing open home whose only entry is `bin` (an older tools install) is
 * tightened the same way; one with any other entry is refused.
 */
export async function prepareToolsDir(): Promise<void> {
  if (!process.env.AEGIS_TOOLS_DIR?.trim()) {
    await ensurePrivateDirectory(aegisHomeDir(), {
      label: "Aegis home",
      onTightened: (path, oldMode) => process.stderr.write(`[AEGIS] Made the Aegis home ${path} private (mode ${oldMode} -> 0700).\n`),
      // A home that an earlier tools install filled only with `bin` is still Aegis's own.
      aegisOwnedEntries: ["bin"],
    });
  }
  await mkdir(getToolsDir(), { recursive: true, mode: 0o700 });
}

type CommandResult = {
  exitCode: number;
  stdout: string;
  stderr: string;
};

const versionCache = new Map<string, string>();

async function readStreamText(stream: ReadableStream<Uint8Array> | null | undefined): Promise<string> {
  if (!stream) {
    return "";
  }

  return (await new Response(stream).text()).trim();
}

async function runCommandCapture(argv: string[]): Promise<CommandResult> {
  const proc = Bun.spawn(argv, { env: buildEnv(), stdout: "pipe", stderr: "pipe" });
  const exitCode = await proc.exited;
  const [stdout, stderr] = await Promise.all([readStreamText(proc.stdout), readStreamText(proc.stderr)]);
  return { exitCode, stdout, stderr };
}

function parseVersion(output: string): string {
  const trimmed = output.trim();
  if (!trimmed) {
    return "unknown";
  }

  const match = trimmed.match(/\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.-]+)?/);
  return match?.[0] ?? trimmed;
}

async function getCommandVersion(commandPath: string): Promise<string> {
  const cached = versionCache.get(commandPath);
  if (cached) {
    return cached;
  }

  try {
    const result = await runCommandCapture([commandPath, "--version"]);
    if (result.exitCode === 0) {
      const version = parseVersion(result.stdout || result.stderr);
      versionCache.set(commandPath, version);
      return version;
    }
  } catch {
    // command unavailable
  }

  versionCache.set(commandPath, "unknown");
  return "unknown";
}

function getProvisionedBinaryPath(scanner: ScannerName): string | null {
  const manifest = loadManifest();
  const entry = manifest.scanners[scanner];
  if (!entry || entry.kind !== "binary") {
    return null;
  }

  const platform = platformModule.detectPlatform();
  const resolvedEntry = resolveToolEntry(manifest, scanner, platform);
  if ("kind" in resolvedEntry) {
    return null;
  }

  return join(platformModule.getToolPath(scanner, entry.version, platform), resolvedEntry.binaryName);
}

/** `1.2.3`, optionally with a pre-release or build suffix: the version folder names Aegis creates. */
const VERSION_NAME = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/;

/** True when both are plain versions and `version` comes before `other`. */
function isOlderVersion(version: string, other: string): boolean {
  return VERSION_NAME.test(version) && VERSION_NAME.test(other) && Bun.semver.order(version, other) < 0;
}

function isRealDirectory(path: string): boolean {
  return lstatSync(path, { throwIfNoEntry: false })?.isDirectory() ?? false;
}

/** A copy of a binary tool that an earlier Aegis version installed. */
type OlderCopy = { version: string; dir: string; path: string };

/**
 * Copies of a binary tool under `<tools>/<tool>/<version>/<platform>/` that are
 * older than the pin, newest first. Symlinks are skipped, and nothing is run:
 * the version is the folder name.
 */
export function findOlderCopies(scanner: ScannerName): OlderCopy[] {
  const manifest = loadManifest();
  if (manifest.scanners[scanner]?.kind !== "binary") return [];
  const pin = getExpectedVersion(manifest, scanner);
  const root = join(getToolsDir(), scanner);
  if (!isRealDirectory(root)) return [];

  const platform = platformModule.detectPlatform();
  const entry = resolveToolEntry(manifest, scanner, platform);
  if ("kind" in entry) return [];
  return readdirSync(root)
    .filter((version) => isOlderVersion(version, pin))
    .map((version) => ({ version, dir: join(root, version), path: join(root, version, platform, entry.binaryName) }))
    .filter(({ dir, path }) =>
      isRealDirectory(dir) && isRealDirectory(join(dir, platform)) && lstatSync(path, { throwIfNoEntry: false })?.isFile())
    .sort((a, b) => Bun.semver.order(b.version, a.version));
}

/**
 * Whether the copy Aegis installed is behind the pin, given what a scan used:
 * `usedPath` is null when it found no copy to run. Undefined when the scan used
 * the pinned version or Aegis never installed an older one.
 */
export function behindPin(
  scanner: ScannerName,
  usedPath: string | null,
  usedVersion?: string,
): { installed: string; required: string } | undefined {
  const manifest = loadManifest();
  const required = getExpectedVersion(manifest, scanner);
  if (usedVersion === required) return undefined;
  if (manifest.scanners[scanner]?.kind === "python-tool") {
    const isOlder = usedPath === join(pythonBinDir(), scanner) && usedVersion !== undefined && isOlderVersion(usedVersion, required);
    return isOlder ? { installed: usedVersion, required } : undefined;
  }
  if (usedPath !== null && usedPath === getProvisionedBinaryPath(scanner)) return undefined;
  const older = findOlderCopies(scanner)[0];
  return older && { installed: older.version, required };
}

/** Whether a process is running a binary from this version folder. True when that cannot be checked. */
async function mayBeRunning(scanner: ScannerName, version: string): Promise<boolean> {
  const pattern = `/${scanner}/${version}/`.replace(/[\\.+]/g, "\\$&");
  try {
    // 0: a process matched, 1: none did, anything else: pgrep failed.
    return (await runCommandCapture(["pgrep", "-f", pattern])).exitCode !== 1;
  } catch {
    return true;
  }
}

/**
 * Deletes the older copies of a binary tool. Call it only once the pinned copy
 * is installed and verified. A copy that a running scan may be using stays
 * until the next install, and a failed delete does not fail the install.
 */
async function removeOlderCopies(scanner: ScannerName): Promise<OlderCopiesCleanup | undefined> {
  const copies = findOlderCopies(scanner);
  if (copies.length === 0) return undefined;
  const result: OlderCopiesCleanup = { removed: [], kept: [] };
  // resolve() drops a trailing slash, which would make lstat follow a symlink.
  const toolsDirIsReal = isRealDirectory(resolve(getToolsDir()));
  for (const { version, dir } of copies) {
    if (!toolsDirIsReal) {
      result.kept.push({ version, reason: "the tool directory is a symlink" });
    } else if (await mayBeRunning(scanner, version)) {
      result.kept.push({ version, reason: "a running scan may be using it; the next install removes it" });
    } else {
      try {
        await rm(dir, { recursive: true, force: true });
        result.removed.push(version);
      } catch (error) {
        result.kept.push({ version, reason: error instanceof Error ? error.message : String(error) });
      }
    }
  }
  return result;
}

export async function getToolStatus(scanner: ScannerName): Promise<ToolInfo> {
  const manifest = loadManifest();
  const expectedVersion = getExpectedVersion(manifest, scanner);

  if (manifest.scanners[scanner]?.kind === "python-tool") {
    const tool = scanner === "semgrep"
      ? await semgrepModule.isSemgrepAvailable()
      : await pythonToolModule.isPythonToolAvailable(scanner);
    if (!tool.available) {
      return { name: scanner, state: "not_installed", version: "", path: "", source: "none" };
    }

    return {
      name: scanner,
      state: tool.version === expectedVersion ? "installed" : "outdated",
      version: tool.version,
      path: tool.path,
      source: tool.path.startsWith(`${pythonBinDir()}/`) ? "provisioned" : "system",
    };
  }

  const platform = platformModule.detectPlatform();
  const resolvedEntry = resolveToolEntry(manifest, scanner, platform);
  if ("kind" in resolvedEntry) {
    throw new Error(`Expected binary manifest entry for ${scanner}`);
  }

  const provisionedPath = join(platformModule.getToolPath(scanner, expectedVersion, platform), resolvedEntry.binaryName);
  if (existsSync(provisionedPath)) {
    const version = await getCommandVersion(provisionedPath);
    return {
      name: scanner,
      state: version === expectedVersion ? "installed" : "outdated",
      version,
      path: provisionedPath,
      source: "provisioned",
    };
  }

  const older = findOlderCopies(scanner)[0];
  if (older) {
    return { name: scanner, state: "outdated", version: older.version, path: older.path, source: "provisioned" };
  }

  const whichResult = await runCommandCapture(["which", scanner]);
  if (whichResult.exitCode === 0 && whichResult.stdout) {
    const systemPath = whichResult.stdout;
    const version = await getCommandVersion(systemPath);
    return {
      name: scanner,
      state: "system",
      version,
      path: systemPath,
      source: "system",
    };
  }

  return { name: scanner, state: "not_installed", version: "", path: "", source: "none" };
}

/**
 * Installs a tool **at its manifest pin**:
 * - binary tools (Trivy, TruffleHog): the sha256-pinned release archive, on
 *   every platform. Homebrew is never used, even when `brew` is on PATH,
 *   because brew installs its own latest and would defeat the pin.
 * - python tools (Semgrep, zizmor): `pipx install --force <tool>==<pin>`, then
 *   `uv tool install <tool>==<pin>`.
 *
 * With `ci: true` the install also fails unless the tool that now resolves
 * reports exactly the pinned version (for example, an older Semgrep earlier on
 * PATH would shadow the pinned one).
 *
 * After a successful install of a binary tool, older copies that Aegis
 * installed are removed (see {@link removeOlderCopies}).
 */
export async function installTool(scanner: ScannerName, options?: { ci?: boolean }): Promise<ProvisionResult> {
  const manifest = loadManifest();
  const expectedVersion = getExpectedVersion(manifest, scanner);

  await prepareToolsDir();
  const result = await installToolBinary(scanner, manifest, expectedVersion);
  if (!result.success) {
    return result;
  }

  if (options?.ci) {
    const status = await getToolStatus(scanner);
    if (status.state !== "installed") {
      return {
        success: false,
        toolPath: status.path || result.toolPath,
        error: `--ci: ${scanner} resolves to ${status.version || "an unknown version"} at ${status.path || "?"}, not the pinned ${expectedVersion}`,
      };
    }
  }

  const isBinary = manifest.scanners[scanner]?.kind === "binary";
  if (!isBinary || (await getCommandVersion(result.toolPath)) !== expectedVersion) {
    return result;
  }
  const olderCopies = await removeOlderCopies(scanner);
  return olderCopies ? { ...result, olderCopies } : result;
}

async function installToolBinary(
  scanner: ScannerName,
  manifest: ReturnType<typeof loadManifest>,
  expectedVersion: string,
): Promise<ProvisionResult> {
  if (scanner === "semgrep") {
    return semgrepModule.provisionSemgrep(expectedVersion);
  }
  if (manifest.scanners[scanner]?.kind === "python-tool") {
    return pythonToolModule.provisionPythonTool(scanner, expectedVersion);
  }

  const platform = platformModule.detectPlatform();
  const resolvedEntry = resolveToolEntry(manifest, scanner, platform);
  if ("kind" in resolvedEntry) {
    throw new Error(`Expected binary manifest entry for ${scanner}`);
  }

  const destinationDir = platformModule.getToolPath(scanner, expectedVersion, platform);
  const downloadUrl = platformModule.resolveDownloadUrl(resolvedEntry.url, expectedVersion, platform, scanner);
  const result = await downloaderModule.atomicDownload(downloadUrl, destinationDir, resolvedEntry.binaryName, resolvedEntry.sha256);

  if (!result.success) {
    return {
      ...result,
      error: `${result.error ?? "download failed"} (pinned ${scanner} ${expectedVersion}; to install an unpinned build yourself: ${unpinnedInstallHint(scanner)})`,
    };
  }

  const verification = await runCommandCapture([result.toolPath, "--version"]);
  if (verification.exitCode !== 0) {
    return {
      success: false,
      toolPath: result.toolPath,
      error: verification.stderr || verification.stdout || `Failed to verify ${scanner}`,
    };
  }

  versionCache.set(result.toolPath, parseVersion(verification.stdout || verification.stderr));
  return { ...result, via: `sha256-pinned release archive (${expectedVersion})` };
}

export async function removeTool(scanner: ScannerName): Promise<void> {
  await rm(join(getToolsDir(), scanner), { recursive: true, force: true });
  if (loadManifest().scanners[scanner]?.kind === "python-tool") {
    // What pipx / uv put under the tool root (see pythonToolEnv); a copy
    // elsewhere on PATH is not Aegis's to remove.
    const python = join(getToolsDir(), "python");
    for (const path of [join(python, "bin", scanner), join(python, "pipx", "venvs", scanner), join(python, "uv", scanner)]) {
      await rm(path, { recursive: true, force: true });
    }
  }
}

export async function listTools(): Promise<ToolInfo[]> {
  const manifest = loadManifest();
  const scanners = Object.keys(manifest.scanners) as ScannerName[];
  return Promise.all(scanners.map((scanner) => getToolStatus(scanner)));
}

export function resolveToolPath(scanner: ScannerName): string | null {
  const provisionedPath = getProvisionedBinaryPath(scanner);
  if (provisionedPath && existsSync(provisionedPath)) {
    return provisionedPath;
  }
  const python = join(pythonBinDir(), scanner);
  if (loadManifest().scanners[scanner]?.kind === "python-tool" && existsSync(python)) {
    return python;
  }

  return Bun.which(scanner) ?? null;
}

const checkedThisSession = new Set<string>();

export function _resetAutoUpdateCache(): void {
  checkedThisSession.clear();
}

/**
 * Reads the auto-update flag. Extracted as an exported, overridable seam so
 * tests can stub it. Opt-in: set `AEGIS_TOOLS_AUTO_UPDATE=1` (the shipped
 * default has always been off).
 */
export function _readAutoUpdatePolicy(): boolean {
  return process.env.AEGIS_TOOLS_AUTO_UPDATE === "1";
}

let autoUpdateOverride: boolean | undefined;

/** Test-only: force the auto-update flag (pass undefined to restore real read). */
export function _setAutoUpdateOverride(value: boolean | undefined): void {
  autoUpdateOverride = value;
}

function isAutoUpdateEnabled(): boolean {
  return autoUpdateOverride ?? _readAutoUpdatePolicy();
}

export async function ensureLatest(scanner: ScannerName): Promise<void> {
  if (checkedThisSession.has(scanner)) {
    return;
  }
  checkedThisSession.add(scanner);

  if (!isAutoUpdateEnabled()) {
    return;
  }

  const status = await getToolStatus(scanner);
  if (status.state === "installed") {
    return;
  }

  try {
    await installTool(scanner);
  } catch {
    // auto-update is best-effort — continue with existing version
  }
}
