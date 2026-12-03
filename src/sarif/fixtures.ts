import type { NormalizedFinding } from "../core/findings.ts";

/** Semgrep + Trivy findings as the scan pipeline hands them to the SARIF builder. */
export const MIXED_SEMGREP_TRIVY_FINDINGS: NormalizedFinding[] = [
  {
    scanner: "semgrep",
    ruleId: "semgrep/jwt-hardcoded-secret",
    message: "Hardcoded JWT secret",
    severity: "high",
    location: { file: "src/auth.ts", startLine: 42 },
    fingerprint: "abc123def456",
    cwe: ["CWE-798"],
    owasp: ["A07:2021 - Identification and Authentication Failures"],
    tools: ["semgrep", "trufflehog"],
  },
  {
    scanner: "semgrep",
    ruleId: "semgrep/sql-injection",
    message: "SQL injection via string concat",
    severity: "high",
    location: { file: "src/auth.ts", startLine: 87, endLine: 90 },
    fingerprint: "def456abc123",
    cwe: ["CWE-89"],
    tools: ["semgrep"],
  },
  {
    scanner: "trivy",
    ruleId: "CVE-2021-23337",
    message: "Lodash command injection",
    severity: "critical",
    location: { file: "package-lock.json" },
    package: "lodash",
    fingerprint: "ghi789jkl012",
    cwe: ["CWE-77"],
    tools: ["trivy"],
  },
];

export const EMPTY_FINDINGS: NormalizedFinding[] = [];
