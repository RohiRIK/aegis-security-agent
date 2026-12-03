import { severityRank, type NormalizedFinding, type PathContext, type Severity } from "./findings.ts";

/**
 * Path context: is a finding's file a test, fixture, QA script or example?
 *
 * Findings on these paths are **kept** — a real credential committed to a
 * fixture is still a leaked credential — but they are marked with `context`
 * and their severity is capped at `low`, with the tool's own severity kept in
 * `originalSeverity`. Nothing is dropped because of its path. (`exclude_paths`
 * in `aegis-rules.json` is the operator's explicit way to drop a path.)
 *
 * Paths are repo-relative with POSIX separators (see `relativizeFinding`).
 */

/** Test code, fixtures, mocks, snapshots, e2e and QA scripts. */
export const TEST_PATH =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|__fixtures__|__snapshots__|fixtures?|spec|specs|e2e|testdata|test[-_]data|mocks?)(?:\/|$)|(?:^|\/)scripts\/qa(?:\/|$)|\.(?:test|spec|snap|stories|e2e)\.[a-z]+$|(?:^|\/)conftest\.py$|_test\.[a-z]+$|(?:^|\/)test_[^/]*\.py$|_spec\.rb$/i;

/** Examples and samples, including `docs/examples/` and `*.example` files. */
export const EXAMPLE_PATH =
  /(?:^|\/)(?:examples?|samples?)(?:\/|$)|(?:^|\/)[^/]*\.(?:example|sample)(?:\.[a-z0-9]+)?$/i;

/** Severity ceiling for a finding on a test or example path. */
export const CONTEXT_SEVERITY_CAP: Severity = "low";

/** Short note for reports: `test path; was critical`, or undefined when unmarked. */
export function contextNote(finding: Pick<NormalizedFinding, "context" | "originalSeverity">): string | undefined {
  if (!finding.context) return undefined;
  const where = finding.context === "test" ? "test path" : "example path";
  return finding.originalSeverity ? `${where}; was ${finding.originalSeverity}` : where;
}

/** The context of a repo-relative path, or undefined for ordinary source. */
export function pathContext(file: string | undefined): PathContext | undefined {
  if (!file) return undefined;
  if (TEST_PATH.test(file)) return "test";
  if (EXAMPLE_PATH.test(file)) return "example";
  return undefined;
}

/**
 * Marks a finding on a test/example path and caps its severity at `low`.
 * Returns the finding unchanged for ordinary paths. Idempotent.
 */
export function applyPathContext(finding: NormalizedFinding): NormalizedFinding {
  if (finding.context) return finding;
  const context = pathContext(finding.location?.file);
  if (!context) return finding;
  const capped = severityRank(finding.severity) < severityRank(CONTEXT_SEVERITY_CAP);
  return {
    ...finding,
    context,
    ...(capped ? { severity: CONTEXT_SEVERITY_CAP, originalSeverity: finding.severity } : {}),
  };
}
