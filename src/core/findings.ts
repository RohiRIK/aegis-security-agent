/**
 * Finding types shared by every scanner adapter, the de-duplicator and the
 * report renderers.
 *
 * - `NormalizedFinding` is what one scanner adapter produces (one tool, one hit).
 * - `AegisFinding` is the public `aegis/v2` shape written to `report.json` and
 *   printed by `aegis scan --json`, after de-duplication across tools.
 *
 * Neither shape ever carries a plaintext secret. Secret scanners may set
 * `secretHash` (sha256 of the matched value) on a `NormalizedFinding` so the
 * de-duplicator can merge two tools' hits on the same credential; the hash is
 * dropped before anything is serialized.
 */

export type Severity = "critical" | "high" | "medium" | "low" | "info";

/**
 * Where a finding sits: a test/fixture/QA/benchmark path, an example/sample
 * path, or a prose document (Markdown and friends).
 */
export type PathContext = "test" | "example" | "docs";

/**
 * How likely a finding is to be the real issue its rule describes. `low` for a
 * likely false positive or a test/example/docs path, `high` when the evidence
 * is exact (a verified secret, a pinned package version), otherwise `medium`. See `core/confidence.ts`.
 */
export type Confidence = "high" | "medium" | "low";

export const CONFIDENCE_ORDER: readonly Confidence[] = ["high", "medium", "low"];

export const SEVERITY_ORDER: readonly Severity[] = ["critical", "high", "medium", "low", "info"];

export function severityRank(severity: Severity): number {
  return SEVERITY_ORDER.indexOf(severity);
}

/** External scanner binaries Aegis drives. */
export type ExternalScannerName = "semgrep" | "trivy" | "trufflehog" | "zizmor" | "gitleaks" | "njsscan";

/** In-process regex scanners (see `core/patterns.ts`). */
export type InternalScannerName =
  | "custom-patterns"
  | "gitleaks-replacement"
  | "path-traversal"
  | "hardcoded-ip"
  | "weak-crypto"
  | "network-exposure"
  | "agent-config";

export type ScannerName = ExternalScannerName | InternalScannerName;

export type NormalizedFinding = {
  scanner: ScannerName;
  ruleId: string;
  message: string;
  severity: Severity;
  location?: {
    file: string;
    startLine?: number;
    endLine?: number;
  };
  package?: string;
  /** Dependency findings: package name, installed and first fixed version (Trivy). */
  packageName?: string;
  installedVersion?: string;
  fixedVersion?: string;
  /**
   * Set when the file is a test, fixture, QA or example path. The finding is
   * kept, its severity is capped at `low`, and the rule's own severity is kept
   * in `originalSeverity`. See `core/path-context.ts`.
   */
  context?: PathContext;
  /** Severity before the path-context cap; only set when the cap changed it. */
  originalSeverity?: Severity;
  /**
   * What the project profile says about where this finding sits, such as
   * "this workflow publishes the container image ghcr.io/x/y". See
   * `core/project-profile.ts`.
   */
  projectNote?: string;
  fingerprint?: string;
  /** Remediation guidance shown in the report's Fix Guide column. */
  fix?: string;
  /** CWE ids as `CWE-<n>`, taken from the scanner's own metadata when it has any. */
  cwe?: string[];
  /**
   * OWASP Top 10 labels: as the scanner reported them, or from the built-in
   * rule taxonomy (`core/rule-taxonomy.ts`, Top 10:2021 labels).
   */
  owasp?: string[];
  /** Every tool that reported this finding, after de-duplication. */
  tools?: string[];
  /** See {@link Confidence}. Set after de-duplication. */
  confidence?: Confidence;
  /**
   * Why the finding is likely a false positive (`core/fp-hints.ts`). The
   * finding is kept, never dropped; only its confidence is lowered.
   */
  likelyFalsePositive?: string;
  /**
   * sha256 of the matched secret value, in memory only. Used to de-duplicate
   * secret hits across tools. Never serialized.
   */
  secretHash?: string;
};

/** Public finding shape, schema `aegis/v2`. */
export type AegisFinding = {
  /** Primary tool (the one whose hit was kept when duplicates merged). */
  tool: string;
  ruleId: string;
  title: string;
  severity: Severity;
  file?: string;
  line?: number;
  cwe: string[];
  owasp: string[];
  fix?: string;
  fingerprint: string;
  /** Every tool that reported this finding. */
  tools: string[];
  /** Affected package, for dependency findings (`name@installedVersion`). */
  package?: string;
  /** Dependency findings: package name, installed version, first fixed version. */
  packageName?: string;
  installedVersion?: string;
  fixedVersion?: string;
  /** `test` or `example` when the file is on such a path; severity is then capped at `low`. */
  context?: PathContext;
  /** The severity the rule or tool gave before the path-context cap. */
  originalSeverity?: Severity;
  /** What the project profile says about where this finding sits. */
  projectNote?: string;
  /** `high`, `medium` or `low`; see `core/confidence.ts`. */
  confidence?: Confidence;
  /** Why the finding is likely a false positive; it is still reported. */
  likelyFalsePositive?: string;
};
