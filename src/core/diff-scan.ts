import { lstat } from "node:fs/promises";
import { basename, join } from "node:path";

import {
  SCANNER_BUDGETS,
  resolveScanner,
  scannerRunner,
  semgrepArgv,
  trufflehogArgv,
  type ScannerResult, scannerCwd
} from "../lib/scanner.ts";
import type { CoverageExclusions, ScanCoverage, ScannerRun, TargetConfigUse } from "../report/types.ts";
import type { ExternalTool } from "./orchestrator.ts";

/**
 * Diff mode (`aegis scan --diff`): which external tools run, and on what, when
 * only the files changed versus a base ref are to be examined.
 *
 * - The built-in families and Semgrep read only the changed files.
 * - TruffleHog reads only the changed files too (its filesystem mode takes a
 *   list of paths), so a secret added in the change is still checked.
 * - Trivy reads lockfiles and manifests, which describe the whole dependency
 *   tree: it runs on the whole target, but only when one of them changed, and
 *   is skipped with that reason otherwise.
 * - Gitleaks and njsscan accept one directory only, so they are skipped.
 */

/**
 * File names whose change can change the dependency tree Trivy reports on. A
 * change to any of them makes a diff-mode scan run Trivy over the whole target.
 */
export const DEPENDENCY_MANIFESTS: ReadonlySet<string> = new Set([
  "package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb",
  "requirements.txt", "Pipfile", "Pipfile.lock", "poetry.lock", "pyproject.toml", "uv.lock", "setup.py", "setup.cfg",
  "go.mod", "go.sum", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock", "gems.rb", "gems.locked",
  "composer.json", "composer.lock", "pom.xml", "build.gradle", "build.gradle.kts", "gradle.lockfile",
  "packages.lock.json", "packages.config", "Directory.Packages.props", "mix.lock", "pubspec.lock",
  "Podfile.lock", "Package.resolved", "conan.lock", "Chart.lock",
]);

/** True when `path` (any separator, any depth) names a dependency manifest or lockfile. */
export function isDependencyManifest(path: string): boolean {
  const name = basename(path);
  return DEPENDENCY_MANIFESTS.has(name) || /^requirements[-_.\w]*\.txt$/i.test(name) || /\.(csproj|fsproj|vbproj)$/i.test(name);
}

/**
 * Most changed files passed to one tool on its command line. Above this the
 * argument list could pass the OS limit, so the tool scans the whole target
 * instead (and says so).
 */
export const MAX_DIFF_ARGV_FILES = 1000;

/** Prefix of every diff-mode skip reason, so the report can tell them from disabled tools. */
export const DIFF_SKIP_PREFIX = "diff mode:";

export type DiffPlan =
  | { kind: "skip"; reason: string }
  | { kind: "whole"; note: string }
  | { kind: "files"; files: string[] };

/**
 * What an external tool does in diff mode. `changed` are all changed paths
 * (relative), `scannable` the absolute paths of those that exist as regular
 * files and are not excluded by `exclude_paths`.
 */
export function planDiffRun(tool: ExternalTool, changed: string[], scannable: string[]): DiffPlan {
  switch (tool) {
    case "trivy": {
      const manifests = changed.filter(isDependencyManifest);
      return manifests.length > 0
        ? { kind: "whole", note: `diff mode: whole target scanned because ${manifests.length} dependency manifest(s) changed (${manifests.slice(0, 3).join(", ")}${manifests.length > 3 ? ", …" : ""})` }
        : { kind: "skip", reason: `${DIFF_SKIP_PREFIX} no dependency manifest or lockfile changed` };
    }
    case "zizmor": {
      const workflows = changed.filter((f) => /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$|(^|\/)action\.ya?ml$|(^|\/)\.github\/dependabot\.ya?ml$/.test(f));
      return workflows.length > 0
        ? { kind: "whole", note: `diff mode: whole target scanned because ${workflows.length} workflow or action file(s) changed` }
        : { kind: "skip", reason: `${DIFF_SKIP_PREFIX} no GitHub Actions workflow or action file changed` };
    }
    case "semgrep":
    case "trufflehog":
      if (scannable.length === 0) return { kind: "skip", reason: `${DIFF_SKIP_PREFIX} no changed files to scan` };
      if (scannable.length > MAX_DIFF_ARGV_FILES) {
        return { kind: "whole", note: `diff mode: ${scannable.length} changed files is over the ${MAX_DIFF_ARGV_FILES}-file limit, whole target scanned` };
      }
      return { kind: "files", files: scannable };
    default:
      return { kind: "skip", reason: `${DIFF_SKIP_PREFIX} ${tool} scans whole directories only, not run on a diff` };
  }
}

/** Absolute paths of the changed files that are regular files (not symlinks, not deleted) and not excluded. */
export async function scannableFiles(dir: string, changed: string[], isExcluded: (file?: string) => boolean): Promise<string[]> {
  const out: string[] = [];
  for (const rel of changed) {
    if (isExcluded(rel)) continue;
    const full = join(dir, rel);
    try {
      if ((await lstat(full)).isFile()) out.push(full);
    } catch {
      // deleted since the diff, or unreadable
    }
  }
  return out;
}

/** Runs Semgrep or TruffleHog over a list of files (uncached: the cache is keyed on one path). */
export async function runOnFiles(
  tool: "semgrep" | "trufflehog",
  files: string[],
  timeoutMs: number | undefined,
  verifySecrets: boolean,
  semgrepPacks?: readonly string[],
  trustTargetConfig = true,
): Promise<ScannerResult> {
  const [first, ...rest] = files;
  const bin = await resolveScanner(tool);
  // Both argv builders end with the target path, so further paths follow it.
  const argv = tool === "semgrep" ? semgrepArgv(bin, first!, semgrepPacks, trustTargetConfig) : trufflehogArgv(bin, first!, verifySecrets);
  return scannerRunner.runScannerWithTimeout([...argv, ...rest], timeoutMs ?? SCANNER_BUDGETS[tool], scannerCwd(trustTargetConfig));
}

/** Why a tool did not run, for the coverage section. */
export function skipReason(run: ScannerRun): string {
  if (run.installHint) return `not installed (${run.installHint})`;
  return run.detail ?? "skipped";
}

/** Builds the coverage statement from what the scan did. */
export function buildCoverage(input: {
  diff?: { baseRef: string; mergeBase: string; changedFiles: number };
  fallbackReason?: string;
  revision: { sha: string; dirty: boolean } | null;
  filesScanned: number;
  excluded: CoverageExclusions;
  scanners: ScannerRun[];
  targetConfig?: TargetConfigUse;
  selection?: { only: string[]; disabled: string[]; enableAll: boolean };
}): ScanCoverage {
  const ran = (s: ScannerRun) => s.status !== "skipped" && s.status !== "nothing-to-scan";
  return {
    mode: input.diff ? "diff" : "full",
    ...(input.diff ? { baseRef: input.diff.baseRef, mergeBase: input.diff.mergeBase, changedFiles: input.diff.changedFiles } : {}),
    ...(input.fallbackReason ? { fallbackReason: input.fallbackReason } : {}),
    ...(input.revision ? { commitSha: input.revision.sha, dirty: input.revision.dirty } : {}),
    builtinsRan: input.scanners.some((s) => s.version === "builtin" && s.status !== "skipped"),
    filesScanned: input.filesScanned,
    excluded: input.excluded,
    toolsRun: input.scanners.filter(ran).map((s) => s.name),
    toolsSkipped: input.scanners.filter((s) => s.status === "skipped").map((s) => ({ name: s.name, reason: skipReason(s) })),
    toolsNothingToScan: input.scanners.filter((s) => s.status === "nothing-to-scan").map((s) => ({ name: s.name, reason: s.detail ?? "nothing to scan" })),
    ...(input.targetConfig ? { targetConfig: input.targetConfig } : {}),
    ...(input.selection && (input.selection.only.length || input.selection.disabled.length || input.selection.enableAll)
      ? { scannerSelection: { only: [...input.selection.only], disabled: [...input.selection.disabled], enableAll: input.selection.enableAll } }
      : {}),
  };
}
