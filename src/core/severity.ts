import type { Severity, NormalizedFinding } from "./findings.ts";

export type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

/**
 * Exit code for `aegis scan` when it could not run (bad target, clone failure,
 * runtime error), and — only with `--strict-tools` — when a tool timed out or
 * crashed. A scan that ran exits 0 regardless of what it found: Aegis reports
 * findings, it never gates on them.
 */
export const SCAN_ERROR_EXIT_CODE = 3;

export function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function tallySeverities(findings: NormalizedFinding[]): SeverityCounts {
  const counts = emptyCounts();
  for (const finding of findings) {
    counts[finding.severity satisfies Severity] += 1;
  }
  return counts;
}

/** Per-tool tally: findings it is the primary tool for, plus how many it reported at all. */
export type ToolCounts = SeverityCounts & {
  /** Findings this tool is the primary (kept) tool for. Sums to the report total across tools. */
  total: number;
  /** Findings this tool reported, including ones merged under another tool. */
  reported: number;
};

/**
 * Counts per tool, keyed by tool name. Every tool in `toolNames` appears, so a
 * tool that ran clean shows zeros rather than being absent.
 */
export function countsByTool(findings: NormalizedFinding[], toolNames: string[] = []): Record<string, ToolCounts> {
  const out: Record<string, ToolCounts> = {};
  const entry = (name: string) => (out[name] ??= { ...emptyCounts(), total: 0, reported: 0 });
  for (const name of toolNames) entry(name);
  for (const f of findings) {
    const primary = entry(f.scanner);
    primary[f.severity] += 1;
    primary.total += 1;
    for (const tool of new Set(f.tools && f.tools.length > 0 ? f.tools : [f.scanner])) entry(tool).reported += 1;
  }
  return out;
}

/** Exit code for a usage error: unknown command or flag, missing or invalid flag value. */
export const USAGE_EXIT_CODE = 2;
