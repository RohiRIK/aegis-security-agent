import { severityRank, type NormalizedFinding, type PathContext, type Severity } from "./findings.ts";

/**
 * Path context: is a finding's file a test, fixture, QA or benchmark file, an
 * example, or a prose document?
 *
 * Findings on these paths are **kept** — a real credential committed to a
 * fixture is still a leaked credential — but they are marked with `context`
 * and their severity is capped at `low`, with the tool's own severity kept in
 * `originalSeverity`. Nothing is dropped because of its path. The one
 * exception to the cap is a *secret* in a prose document (`docs`): a token
 * pasted into a README is a leak whether or not the file is code, so it keeps
 * its severity and its mark is not applied. (`exclude_paths`
 * in `aegis-rules.json` is the operator's explicit way to drop a path.)
 *
 * Paths are repo-relative with POSIX separators (see `relativizeFinding`).
 */

/** Test code, fixtures, mocks, snapshots, e2e, QA scripts and benchmark data. */
export const TEST_PATH =
  /(?:^|\/)(?:tests?|__tests__|__mocks__|__fixtures__|__snapshots__|fixtures?|spec|specs|e2e|testdata|test[-_]data|mocks?|bench|benches|benchmarks?)(?:\/|$)|(?:^|\/)scripts\/qa(?:\/|$)|\.(?:test|spec|snap|stories|e2e)\.[a-z]+$|(?:^|\/)conftest\.py$|_test\.[a-z]+$|(?:^|\/)test_[^/]*\.py$|_spec\.rb$/i;

/** Examples and samples, including `docs/examples/` and `*.example` files. */
export const EXAMPLE_PATH =
  /(?:^|\/)(?:examples?|samples?)(?:\/|$)|(?:^|\/)[^/]*\.(?:example|sample)(?:\.[a-z0-9]+)?$/i;

/**
 * Prose documents: Markdown, MDX, reStructuredText, AsciiDoc. They describe
 * commands (`rm -rf /`, `curl … | sh`) rather than run them. Not `.txt`:
 * `requirements.txt` and friends are configuration.
 */
export const DOC_PATH = /\.(?:md|mdx|markdown|rst|adoc)$/i;

/** Severity ceiling for a finding on a test, example or docs path. */
export const CONTEXT_SEVERITY_CAP: Severity = "low";

/** Short note for reports: `test path; was critical`, or undefined when unmarked. */
export function contextNote(finding: Pick<NormalizedFinding, "context" | "originalSeverity">): string | undefined {
  if (!finding.context) return undefined;
  const where = finding.context === "test" ? "test path" : finding.context === "docs" ? "docs path" : "example path";
  return finding.originalSeverity ? `${where}; was ${finding.originalSeverity}` : where;
}

/** The context of a repo-relative path, or undefined for ordinary source. */
export function pathContext(file: string | undefined): PathContext | undefined {
  if (!file) return undefined;
  if (TEST_PATH.test(file)) return "test";
  if (EXAMPLE_PATH.test(file)) return "example";
  if (DOC_PATH.test(file)) return "docs";
  return undefined;
}

/**
 * A hard-coded credential finding: CWE-798, a secret hash, or any hit from the
 * built-in secret family (its private-key-block rule carries neither a hash nor,
 * before the orchestrator tags it, a CWE).
 */
function isSecretFinding(finding: NormalizedFinding): boolean {
  return (
    finding.secretHash !== undefined ||
    finding.scanner === "gitleaks-replacement" ||
    (finding.cwe ?? []).includes("CWE-798")
  );
}

/**
 * Marks a finding on a test/example/docs path and caps its severity at `low`.
 * Returns the finding unchanged for ordinary paths, and for a secret in a
 * prose document (see the file header). Idempotent.
 */
export function applyPathContext(finding: NormalizedFinding): NormalizedFinding {
  if (finding.context) return finding;
  const context = pathContext(finding.location?.file);
  if (!context) return finding;
  if (context === "docs" && isSecretFinding(finding)) return finding;
  // SKILL.md / CLAUDE.md / AGENTS.md are instructions the agent loads and
  // follows, not prose: an agent-config finding there keeps its severity.
  if (context === "docs" && finding.scanner === "agent-config") return finding;
  const capped = severityRank(finding.severity) < severityRank(CONTEXT_SEVERITY_CAP);
  return {
    ...finding,
    context,
    ...(capped ? { severity: CONTEXT_SEVERITY_CAP, originalSeverity: finding.severity } : {}),
  };
}
