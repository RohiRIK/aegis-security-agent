import type { NormalizedFinding } from "../core/findings.ts";
import type { SeverityCounts } from "../core/severity.ts";

export type ScannerRun = {
  name: string;
  version: string;
  /** `ok` | `cached` | `timeout` | `error` | `skipped` (disabled, or not installed). */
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
  /** Set when the tool ran but reported problems of its own (e.g. Semgrep files it could only partly parse). */
  warning?: string;
};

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
};
