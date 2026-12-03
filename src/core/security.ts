import crypto from "node:crypto";
import type { AegisEventSeverity, NormalizedFinding } from "../events/types.ts";

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export type SemgrepFinding = {
  rule: string;
  severity: string;
  message: string;
  line: number;
  endLine?: number;
  file?: string;
};

type SemgrepResult = {
  check_id?: string;
  path?: string;
  extra?: {
    severity?: string;
    message?: string;
  };
  start?: {
    line?: number;
  };
  end?: {
    line?: number;
  };
};

export function parseSemgrepFindings(stdout: string): SemgrepFinding[] {
  let parsed: { results?: SemgrepResult[] };
  try {
    parsed = JSON.parse(stdout) as { results?: SemgrepResult[] };
  } catch {
    return [];
  }

  const results = Array.isArray(parsed.results) ? parsed.results : [];
  return results
    .filter((result) => result.extra?.severity === "ERROR")
    .map((result) => ({
      rule: result.check_id ?? "unknown",
      severity: result.extra?.severity ?? "ERROR",
      message: result.extra?.message ?? "",
      line: result.start?.line ?? 0,
      endLine: result.end?.line,
      ...(result.path ? { file: result.path } : {}),
    }));
}

// ---------------------------------------------------------------------------
// Normalized finding converters
// ---------------------------------------------------------------------------

type TrivyVulnerability = {
  VulnerabilityID?: string;
  Severity?: string;
  Title?: string;
  PkgName?: string;
};

type TrivyOutput = {
  Results?: Array<{
    Vulnerabilities?: TrivyVulnerability[];
  }>;
};

function computeFingerprint(parts: string[]): string {
  return crypto.createHash("sha256").update(parts.join(":")).digest("hex").slice(0, 12);
}

function mapSemgrepSeverity(severity: string): AegisEventSeverity {
  switch (severity.toUpperCase()) {
    case "ERROR":
      return "high";
    case "WARNING":
      return "medium";
    case "INFO":
      return "low";
    default:
      return "medium";
  }
}

function mapTrivySeverity(severity: string): AegisEventSeverity {
  switch (severity.toUpperCase()) {
    case "CRITICAL":
      return "critical";
    case "HIGH":
      return "high";
    case "MEDIUM":
      return "medium";
    case "LOW":
      return "low";
    default:
      return "medium";
  }
}

export function semgrepToNormalized(findings: SemgrepFinding[], filePath: string): NormalizedFinding[] {
  return findings.map((f) => {
    const file = f.file ?? filePath;
    return {
      scanner: "semgrep" as const,
      ruleId: `semgrep/${f.rule}`,
      message: f.message,
      severity: mapSemgrepSeverity(f.severity),
      location: {
        file,
        startLine: f.line,
        endLine: f.endLine,
      },
      fingerprint: computeFingerprint(["semgrep", `semgrep/${f.rule}`, file, String(f.line)]),
    };
  });
}

export function trivyToNormalized(stdout: string, packageName: string): NormalizedFinding[] {
  let parsed: TrivyOutput;
  try {
    parsed = JSON.parse(stdout) as TrivyOutput;
  } catch {
    return [];
  }

  const findings: NormalizedFinding[] = [];
  for (const result of parsed.Results ?? []) {
    for (const vuln of result.Vulnerabilities ?? []) {
      const ruleId = vuln.VulnerabilityID ?? "unknown";
      const pkg = vuln.PkgName ?? packageName;
      findings.push({
        scanner: "trivy" as const,
        ruleId,
        message: vuln.Title ?? "",
        severity: mapTrivySeverity(vuln.Severity ?? "UNKNOWN"),
        package: pkg,
        fingerprint: computeFingerprint(["trivy", ruleId, pkg]),
      });
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// TruffleHog normalizer
// ---------------------------------------------------------------------------

type TrufflehogResult = {
  DetectorName?: string;
  Verified?: boolean;
  SourceMetadata?: {
    Data?: {
      Filesystem?: { file?: string; line?: number };
      Git?: { file?: string; line?: number };
    };
  };
};

function extractTrufflehogLocation(result: TrufflehogResult): { file: string; line?: number } | null {
  const data = result.SourceMetadata?.Data;
  const source = data?.Filesystem ?? data?.Git;
  if (!source?.file) return null;
  return { file: source.file, line: typeof source.line === "number" ? source.line : undefined };
}

/**
 * Parses TruffleHog `filesystem --json` NDJSON output into normalized findings.
 * Verified secrets are CRITICAL; unverified pattern hits are HIGH.
 * NEVER copies the raw secret value into the finding.
 */
export function trufflehogToNormalized(stdout: string): NormalizedFinding[] {
  const findings: NormalizedFinding[] = [];
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (trimmed.length === 0) continue;

    let result: TrufflehogResult;
    try {
      result = JSON.parse(trimmed) as TrufflehogResult;
    } catch {
      continue;
    }
    if (!result.DetectorName) continue;

    const verified = result.Verified === true;
    const detector = result.DetectorName;
    const location = extractTrufflehogLocation(result);
    const ruleId = `trufflehog/${detector}`;
    const fingerprintParts = ["trufflehog", ruleId, location?.file ?? "", String(location?.line ?? 0), String(verified)];

    findings.push({
      scanner: "trufflehog" as const,
      ruleId,
      message: `${verified ? "Verified" : "Unverified"} secret detected: ${detector}`,
      severity: verified ? "critical" : "high",
      ...(location
        ? { location: { file: location.file, ...(location.line != null ? { startLine: location.line } : {}) } }
        : {}),
      fingerprint: computeFingerprint(fingerprintParts),
    });
  }
  return findings;
}
