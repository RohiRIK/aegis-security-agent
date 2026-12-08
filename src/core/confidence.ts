import type { Confidence, NormalizedFinding } from "./findings.ts";

/**
 * Confidence that a finding is the real issue its rule describes:
 * - `low`: a built-in false-positive hint matched (`likelyFalsePositive`), or
 *   the file is a test, example or docs path;
 * - `high`: TruffleHog verified the secret (critical), or Trivy matched an
 *   exact installed package version. Repetition across scanners is not
 *   independent evidence, so a merged finding is not raised for it;
 * - otherwise the tool's own rating when it gives one (zizmor's
 *   `determinations.confidence`), else `medium`.
 * Severity is not changed here; triage sorts by severity, then confidence.
 */
export function confidenceOf(f: NormalizedFinding): Confidence {
  if (f.likelyFalsePositive || f.context) return "low";
  if (f.scanner === "trufflehog" && f.severity === "critical") return "high";
  if (f.scanner === "trivy" && f.packageName && f.installedVersion) return "high";
  return f.confidence ?? "medium";
}

export function withConfidence(findings: NormalizedFinding[]): NormalizedFinding[] {
  return findings.map((f) => ({ ...f, confidence: confidenceOf(f) }));
}

/** Sort key: high first. Missing (older reports) counts as medium. */
export function confidenceRank(c: Confidence | undefined): number {
  return c === "high" ? 0 : c === "low" ? 2 : 1;
}
