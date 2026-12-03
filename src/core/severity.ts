import type { AegisEventSeverity, NormalizedFinding } from "../events/types.ts";

export type SeverityCounts = {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
};

/**
 * Exit code for `aegis scan` when it could not run (bad target, clone failure,
 * runtime error). A scan that ran exits 0 regardless of what it found: Aegis
 * reports findings, it never gates on them.
 */
export const SCAN_ERROR_EXIT_CODE = 3;

export function emptyCounts(): SeverityCounts {
  return { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
}

export function tallySeverities(findings: NormalizedFinding[]): SeverityCounts {
  const counts = emptyCounts();
  for (const finding of findings) {
    counts[finding.severity satisfies AegisEventSeverity] += 1;
  }
  return counts;
}
