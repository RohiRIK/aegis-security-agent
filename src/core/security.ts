import crypto from "node:crypto";
import { severityRank, type Severity, type NormalizedFinding } from "./findings.ts";
import { toRelativePath } from "./dedupe.ts";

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
  cwe?: string[];
  owasp?: string[];
};

type SemgrepResult = {
  check_id?: string;
  path?: string;
  extra?: {
    severity?: string;
    message?: string;
    metadata?: {
      cwe?: unknown;
      owasp?: unknown;
    };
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
      cwe: extractCweIds(result.extra?.metadata?.cwe),
      owasp: toStringList(result.extra?.metadata?.owasp),
    }));
}

type SemgrepError = { type?: unknown; level?: unknown; path?: unknown };

/**
 * Summarises Semgrep's own `errors` array — files it could only partly parse,
 * rules that failed — so a clean result is not mistaken for full coverage.
 * Returns undefined when Semgrep reported none. Paths are made relative to
 * `root`. Semgrep error text never carries a matched value.
 */
export function semgrepWarnings(stdout: string, root?: string): string | undefined {
  let parsed: { errors?: unknown };
  try {
    parsed = JSON.parse(stdout) as { errors?: unknown };
  } catch {
    return undefined;
  }
  if (!Array.isArray(parsed?.errors) || parsed.errors.length === 0) return undefined;
  const byType = new Map<string, string[]>();
  for (const raw of parsed.errors as SemgrepError[]) {
    if (!raw || typeof raw !== "object") continue;
    const type = Array.isArray(raw.type) ? String(raw.type[0]) : typeof raw.type === "string" ? raw.type : "error";
    const files = byType.get(type) ?? [];
    if (typeof raw.path === "string") {
      const rel = root ? toRelativePath(raw.path, root) : raw.path;
      if (!files.includes(rel)) files.push(rel);
    }
    byType.set(type, files);
  }
  const parts = [...byType.entries()].map(([type, files]) => {
    const shown = files.slice(0, 3).join(", ");
    const more = files.length > 3 ? ` +${files.length - 3} more` : "";
    return files.length > 0 ? `${type} in ${files.length} file(s): ${shown}${more}` : type;
  });
  return `semgrep reported ${parsed.errors.length} error(s) — ${parts.join("; ")}`;
}

function toStringList(value: unknown): string[] {
  if (typeof value === "string") return value.trim() ? [value.trim()] : [];
  if (!Array.isArray(value)) return [];
  return value.filter((v): v is string => typeof v === "string" && v.trim().length > 0).map((v) => v.trim());
}

/**
 * Pulls `CWE-<n>` ids out of scanner metadata. Semgrep writes
 * `"CWE-79: Improper Neutralization ..."`, Trivy writes `"CWE-405"`, njsscan
 * writes `"cwe-79"`. Output is de-duplicated, upper-case, in first-seen order.
 */
export function extractCweIds(value: unknown): string[] {
  const out: string[] = [];
  for (const entry of toStringList(value)) {
    for (const match of entry.matchAll(/CWE-(\d+)/gi)) {
      const id = `CWE-${match[1]}`;
      if (!out.includes(id)) out.push(id);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Normalized finding converters
// ---------------------------------------------------------------------------

type TrivyVulnerability = {
  VulnerabilityID?: string;
  Severity?: string;
  Title?: string;
  PkgName?: string;
  InstalledVersion?: string;
  FixedVersion?: string;
  CweIDs?: unknown;
};

/**
 * One entry of `Results[].Misconfigurations[]` (`trivy fs --scanners misconfig`).
 * Trivy 0.70 reports ids such as `KSV-0009` / `AWS-0107` / `DS-0002` in `ID`;
 * older releases put the `AVD-…` form in `AVDID`. `CauseMetadata.Code` quotes the
 * offending source lines and is deliberately never read.
 */
type TrivyMisconfiguration = {
  ID?: string;
  AVDID?: string;
  Title?: string;
  Description?: string;
  Message?: string;
  Resolution?: string;
  Severity?: string;
  PrimaryURL?: string;
  Status?: string;
  CauseMetadata?: {
    Resource?: string;
    StartLine?: number;
    EndLine?: number;
  };
};

type TrivyOutput = {
  Results?: Array<{
    Target?: string;
    Vulnerabilities?: TrivyVulnerability[];
    Misconfigurations?: TrivyMisconfiguration[];
  }>;
};

export type TrivyNormalizeOptions = {
  /**
   * Drop dependency vulnerabilities below this severity. Used when one Trivy
   * run asks for a lower `--severity` floor (for misconfigurations) than Aegis
   * reports for CVEs. Misconfigurations are never filtered here.
   */
  minVulnSeverity?: Severity;
};

function computeFingerprint(parts: string[]): string {
  return crypto.createHash("sha256").update(parts.join(":")).digest("hex").slice(0, 12);
}

function mapSemgrepSeverity(severity: string): Severity {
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

function mapTrivySeverity(severity: string): Severity {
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

export function semgrepToNormalized(findings: SemgrepFinding[], filePath: string, root?: string): NormalizedFinding[] {
  return findings.map((f) => {
    // Fingerprint from the repo-relative path so the same tree checked out in
    // two places yields the same fingerprint.
    const file = root ? toRelativePath(f.file ?? filePath, root) : (f.file ?? filePath);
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
      ...(f.cwe && f.cwe.length > 0 ? { cwe: f.cwe } : {}),
      ...(f.owasp && f.owasp.length > 0 ? { owasp: f.owasp } : {}),
    };
  });
}

export function trivyToNormalized(stdout: string, packageName: string, options?: TrivyNormalizeOptions): NormalizedFinding[] {
  let parsed: TrivyOutput;
  try {
    parsed = JSON.parse(stdout) as TrivyOutput;
  } catch {
    return [];
  }

  const findings: NormalizedFinding[] = [];
  for (const result of parsed?.Results ?? []) {
    const target = typeof result.Target === "string" && result.Target.length > 0 ? result.Target : undefined;
    for (const vuln of Array.isArray(result.Vulnerabilities) ? result.Vulnerabilities : []) {
      const severity = mapTrivySeverity(vuln.Severity ?? "UNKNOWN");
      if (options?.minVulnSeverity && severityRank(severity) > severityRank(options.minVulnSeverity)) continue;
      const ruleId = vuln.VulnerabilityID ?? "unknown";
      const pkg = vuln.PkgName ?? packageName;
      const version = vuln.InstalledVersion ? `@${vuln.InstalledVersion}` : "";
      const cwe = extractCweIds(vuln.CweIDs);
      findings.push({
        scanner: "trivy" as const,
        ruleId,
        message: vuln.Title || `${ruleId} in ${pkg}`,
        severity,
        package: `${pkg}${version}`,
        ...(pkg ? { packageName: pkg } : {}),
        ...(vuln.InstalledVersion ? { installedVersion: vuln.InstalledVersion } : {}),
        ...(vuln.FixedVersion ? { fixedVersion: vuln.FixedVersion } : {}),
        ...(target ? { location: { file: target } } : {}),
        fingerprint: computeFingerprint(["trivy", ruleId, pkg, vuln.InstalledVersion ?? "", target ?? ""]),
        ...(vuln.FixedVersion ? { fix: `Upgrade ${pkg} to ${vuln.FixedVersion} or later.` } : {}),
        ...(cwe.length > 0 ? { cwe } : {}),
      });
    }
    if (target) {
      for (const misconf of Array.isArray(result.Misconfigurations) ? result.Misconfigurations : []) {
        const finding = trivyMisconfigToNormalized(misconf, target);
        if (finding) findings.push(finding);
      }
    }
  }
  return findings;
}

function nonEmpty(value: unknown): string | undefined {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : undefined;
}

function positiveLine(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value > 0 ? value : undefined;
}

/**
 * One failed Trivy IaC check (Terraform, CloudFormation, Kubernetes, Helm,
 * Dockerfile, …) as an Aegis finding. Passing checks (`Status` other than
 * `FAIL`, only present with `--include-non-failures`) are dropped.
 *
 * - `ruleId` is Trivy's check id (`KSV-0009`, `AWS-0107`, `DS-0002`), falling
 *   back to the `AVD-…` id older releases report.
 * - `message` is the check title, plus Trivy's instance message when it says
 *   something the title does not (it names the resource, e.g. the pod).
 * - `fix` is the check's `Resolution`, with its documentation link.
 * - The fingerprint covers file, line and resource but not the wording, so a
 *   Trivy update that rewords a check keeps the finding's identity.
 */
function trivyMisconfigToNormalized(misconf: TrivyMisconfiguration, target: string): NormalizedFinding | undefined {
  if (!misconf || typeof misconf !== "object") return undefined;
  const status = nonEmpty(misconf.Status);
  if (status && status.toUpperCase() !== "FAIL") return undefined;

  const ruleId = nonEmpty(misconf.ID) ?? nonEmpty(misconf.AVDID) ?? "trivy-misconfig";
  const title = nonEmpty(misconf.Title) ?? nonEmpty(misconf.Description) ?? ruleId;
  const detail = nonEmpty(misconf.Message);
  const message = detail && detail !== title ? `${title} — ${detail}` : title;

  const cause = misconf.CauseMetadata && typeof misconf.CauseMetadata === "object" ? misconf.CauseMetadata : {};
  const startLine = positiveLine(cause.StartLine);
  const endLine = startLine != null ? positiveLine(cause.EndLine) : undefined;
  const resource = nonEmpty(cause.Resource) ?? "";

  const resolution = nonEmpty(misconf.Resolution);
  const url = nonEmpty(misconf.PrimaryURL);
  const fix = resolution
    ? `${resolution}${/[.!?]$/.test(resolution) ? "" : "."}${url ? ` See ${url}` : ""}`
    : `Review the configuration against Trivy check ${ruleId}${url ? ` (${url})` : ""}.`;

  return {
    scanner: "trivy" as const,
    ruleId,
    message,
    severity: mapTrivySeverity(misconf.Severity ?? "UNKNOWN"),
    location: {
      file: target,
      ...(startLine != null ? { startLine } : {}),
      ...(endLine != null && endLine >= startLine! ? { endLine } : {}),
    },
    // "misconfig" keeps these apart from the vulnerability fingerprints above.
    fingerprint: computeFingerprint(["trivy", "misconfig", ruleId, target, String(startLine ?? 0), resource]),
    fix,
  };
}

// ---------------------------------------------------------------------------
// TruffleHog normalizer
// ---------------------------------------------------------------------------

type TrufflehogResult = {
  DetectorName?: string;
  Verified?: boolean;
  /** Plaintext secret. Read only to hash it in memory; never copied into a finding. */
  Raw?: string;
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

/** sha256 of a secret value, hex. Used only in memory for de-duplication. */
export function hashSecret(value: string): string {
  return crypto.createHash("sha256").update(value).digest("hex");
}

/** `scheme://user:password@host`: group 1 is the password, as the built-in rule captures it. */
const URL_CREDENTIAL_RE = /^[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:([^/\s@]+)@/i;

/**
 * The value TruffleHog's hit is de-duplicated on. Its `URI` detector reports
 * the whole URL (`https://user:password@host`) as `Raw`, while the built-in
 * `basic-auth-in-url` rule hashes only the password, so hashing the whole URL
 * left one credential as two findings. For a URL with a password, hash the
 * password; everything else hashes `Raw` as before.
 */
export function trufflehogDedupeValue(detector: string, raw: string): string {
  if (detector !== "URI") return raw;
  return URL_CREDENTIAL_RE.exec(raw)?.[1] ?? raw;
}

/**
 * Parses TruffleHog `filesystem --json` NDJSON output into normalized findings.
 * Verified secrets are CRITICAL; unverified pattern hits are HIGH. With
 * verification off (the default) every hit is reported as not verified.
 * NEVER copies the raw secret value into the finding: `Raw` is hashed in
 * memory for de-duplication and the hash is never serialized.
 */
export function trufflehogToNormalized(stdout: string, options?: { verification?: boolean; root?: string }): NormalizedFinding[] {
  const verification = options?.verification ?? false;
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
    const rawLocation = extractTrufflehogLocation(result);
    const location = rawLocation && options?.root ? { ...rawLocation, file: toRelativePath(rawLocation.file, options.root) } : rawLocation;
    const ruleId = `trufflehog/${detector}`;
    // `verified` is deliberately not part of the fingerprint: toggling
    // --verify-secrets must not change a finding's identity.
    const fingerprintParts = ["trufflehog", ruleId, location?.file ?? "", String(location?.line ?? 0)];

    findings.push({
      scanner: "trufflehog" as const,
      ruleId,
      message: verified
        ? `Verified secret detected: ${detector}`
        : verification
          ? `Unverified secret detected: ${detector}`
          : `Secret detected (not verified; verification is off): ${detector}`,
      severity: verified ? "critical" : "high",
      cwe: ["CWE-798"],
      ...(typeof result.Raw === "string" && result.Raw.length > 0 ? { secretHash: hashSecret(trufflehogDedupeValue(detector, result.Raw)) } : {}),
      ...(location
        ? { location: { file: location.file, ...(location.line != null ? { startLine: location.line } : {}) } }
        : {}),
      fingerprint: computeFingerprint(fingerprintParts),
    });
  }
  return findings;
}
