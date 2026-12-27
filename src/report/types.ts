import type { NormalizedFinding } from "../core/findings.ts";
import type { NpmEvidence } from "./npm-evidence.ts";
import type { ProjectProfile } from "../core/project-profile.ts";
import type { SeverityCounts } from "../core/severity.ts";

export type ScannerRun = {
  name: string;
  version: string;
  /** `ok` | `cached` | `nothing-to-scan` (ran, found no input of its kind) | `timeout` | `error` | `skipped` (disabled, or not installed). */
  status: string;
  durationMs: number;
  /** What this scanner was configured to look for — shown in Scanner Detail. */
  detail?: string;
  /** How many rules/patterns it applied, when the count is knowable. */
  ruleCount?: number;
  /** Set when the tool is not installed: how to install it. */
  installHint?: string;
  /** Set on `timeout` / `error`: what went wrong (tool stderr tail, exit code). */
  error?: string;
  /** Set when the tool reported problems of its own (e.g. Semgrep files it could only partly parse), or when the copy Aegis installed is older than the version it needs. */
  warning?: string;
  /** Native output schema number, not a ruleset or advisory DB version. */
  outputSchemaVersion?: number;
};

export type BehindTool = { name: string; installed: string; required: string };

export type ScanReport = {
  repo: string;
  target: string;
  /** UTC date of the scan, `YYYY-MM-DD`. */
  date: string;
  /** ISO-8601 UTC start time. */
  startedAt?: string;
  commit: string;
  counts: SeverityCounts;
  /** De-duplicated findings. */
  findings: NormalizedFinding[];
  /** Findings before cross-tool de-duplication. */
  rawFindingCount?: number;
  /** Tools that timed out or crashed. */
  degraded: string[];
  /** Tools skipped because they are not installed. */
  skipped?: string[];
  scanners: ScannerRun[];
  /** Aegis version that produced the report — shown in the footer. */
  toolVersion?: string;
  /** Wall-clock time for the whole scan. */
  durationMs?: number;
  /** Files read by the built-in walker. */
  filesScanned?: number;
  /** What was and was not examined: scan mode, revision, exclusions, tools run or skipped. */
  coverage?: ScanCoverage;
  /** Problems with the target's `aegis-rules.json`, printed with the scan summary; not saved in the report. */
  configWarnings?: string[];
  /** Scanners whose Aegis-installed copy is older than the pin, printed with the scan summary; not saved in the report. */
  behindTools?: BehindTool[];
  npmEvidence?: NpmEvidence;
  /** What the project is and ships, each statement with its file and line. */
  project?: ProjectProfile;
};

/** Files the built-in walker left out, by reason. */
export type CoverageExclusions = {
  /** Paths (files and directories) hidden by `exclude_paths`, `.aegisignore` or `.gitignore`. */
  ignoreRules: number;
  /** Files over the size limit (2 MiB). */
  oversized: number;
  /** Binary files: a binary/media/archive extension, or a NUL byte in the content. */
  binary: number;
  /** Lockfiles, minified bundles and symlinks. */
  other: number;
  /** Lines over 2000 characters in files that were read; the content rules skip them. Absent in older reports. */
  longLines?: number;
  /** Vendored and build directories not walked (`node_modules`, `dist`, …). Absent in older reports. */
  skippedDirs?: number;
};

/**
 * The coverage statement of a scan: which part of the tree, at which revision,
 * was examined by which tools. A diff-mode scan says so here, so a short
 * report is never mistaken for a clean full one.
 */
export type TargetConfigUse = "honoured" | "ignored-flag" | "ignored-remote" | "ignored" | "invalid-rules";

export type ScanCoverage = {
  /** `full`: the whole target. `diff`: only files changed versus `baseRef`. */
  mode: "full" | "diff";
  /** Diff mode: the ref compared with, as given or detected (`origin/main`). */
  baseRef?: string;
  /** Diff mode: the commit compared with (merge-base of `HEAD` and `baseRef`). */
  mergeBase?: string;
  /** Diff mode: changed, added and untracked files under the target (deleted files are not counted). */
  changedFiles?: number;
  /** Set when `--diff` was asked for but could not be honoured; the scan then covered the whole target. */
  fallbackReason?: string;
  /** Full `HEAD` sha; absent outside git. */
  commitSha?: string;
  /** Whether the work tree had uncommitted or untracked changes; absent outside git. */
  dirty?: boolean;
  /** Whether any built-in rule family ran. Absent in older reports. */
  builtinsRan?: boolean;
  /** Files the built-in walker read, not a total across scanners. */
  filesScanned: number;
  excluded: CoverageExclusions;
  /** Tools and built-in families that ran and examined input (any status but `skipped` and `nothing-to-scan`). */
  toolsRun: string[];
  /** Tools and built-in families that did not run, with the reason. */
  toolsSkipped: { name: string; reason: string }[];
  /** Tools that ran but found no input of their kind (no workflows, no lockfile or IaC file). Absent in older reports. */
  toolsNothingToScan?: { name: string; reason: string }[];
  /**
   * Whether the target's own `aegis-rules.json`, `.aegisignore` and `.gitignore`
   * were read: `honoured`, `ignored-flag` (`--ignore-target-config`),
   * `ignored-remote` (a cloned git URL) or `ignored`. `invalid-rules`: the
   * ignore files were read but `aegis-rules.json` was unusable. Absent in older reports.
   */
  targetConfig?: TargetConfigUse;
  /** The CLI scanner selection, when one was given (`--scanners`, `--scanner-disable`, `--scanner-enable-all`). */
  scannerSelection?: { only: string[]; disabled: string[]; enableAll: boolean };
  /** Aegis version that produced the report. */
  aegisVersion?: string;
};
