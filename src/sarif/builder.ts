import { SEVERITY_ORDER, type NormalizedFinding, type Severity } from "../core/findings.ts";
import type { ScannerRun } from "../report/types.ts";
import type {
  SarifInvocation,
  SarifLevel,
  SarifLocation,
  SarifLog,
  SarifReportingDescriptor,
  SarifResult,
  SarifRun,
  SarifToolComponent,
} from "./types.ts";

const SARIF_SCHEMA =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

const AEGIS_NAME = "aegis-security-agent";
const AEGIS_URI = "https://github.com/RohiRIK/aegis-security-agent";

/** Base id for repo-relative artifact URIs (GitHub code scanning's convention). */
export const SRCROOT = "%SRCROOT%";

/** Upstream homepages, for `driver.informationUri`. */
const TOOL_URIS: Record<string, string> = {
  semgrep: "https://semgrep.dev",
  trivy: "https://trivy.dev",
  trufflehog: "https://github.com/trufflesecurity/trufflehog",
  zizmor: "https://docs.zizmor.sh",
  gitleaks: "https://github.com/gitleaks/gitleaks",
  njsscan: "https://github.com/ajinabraham/njsscan",
};

/**
 * GitHub's `security-severity` score per Aegis severity. GitHub buckets 9.0+
 * as critical, 7.0–8.9 high, 4.0–6.9 medium, 0.1–3.9 low; SARIF `level` alone
 * would collapse critical and high into `error`.
 */
export const SECURITY_SEVERITY: Record<Severity, string> = {
  critical: "9.5",
  high: "8.0",
  medium: "5.5",
  low: "2.0",
  info: "0.0",
};

function aegisSeverityToSarifLevel(severity: Severity): SarifLevel {
  switch (severity) {
    case "critical":
    case "high":
      return "error";
    case "medium":
      return "warning";
    case "low":
    case "info":
      return "note";
  }
}

const SEMVER = /^\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/;

function artifactLocation(file: string): SarifLocation["physicalLocation"]["artifactLocation"] {
  // Repo-relative paths resolve against the checkout root; an absolute path
  // (outside the scan root) is kept as-is rather than misattributed.
  return file.startsWith("/") ? { uri: `file://${encodeURI(file)}` } : { uri: encodeURI(file), uriBaseId: SRCROOT };
}

function findingToResult(finding: NormalizedFinding): SarifResult {
  const result: SarifResult = {
    ruleId: finding.ruleId,
    level: aegisSeverityToSarifLevel(finding.severity),
    message: { text: finding.message },
  };

  if (finding.location) {
    const loc: SarifLocation = {
      physicalLocation: {
        artifactLocation: artifactLocation(finding.location.file),
        ...(finding.location.startLine != null && finding.location.startLine > 0
          ? {
              region: {
                startLine: finding.location.startLine,
                ...(finding.location.endLine != null && finding.location.endLine >= finding.location.startLine
                  ? { endLine: finding.location.endLine }
                  : {}),
              },
            }
          : {}),
      },
    };
    result.locations = [loc];
  }

  if (finding.fingerprint) {
    result.fingerprints = { "aegis/v2": finding.fingerprint };
    // GitHub code scanning tracks an alert across uploads by partialFingerprints;
    // without them it falls back to its own line hash, which breaks when lines move.
    result.partialFingerprints = { "aegis/v2": finding.fingerprint };
  }

  const properties: Record<string, unknown> = {
    scanner: finding.scanner,
    tools: finding.tools && finding.tools.length > 0 ? finding.tools : [finding.scanner],
    severity: finding.severity,
    "security-severity": SECURITY_SEVERITY[finding.severity],
  };
  if (finding.originalSeverity) properties.originalSeverity = finding.originalSeverity;
  if (finding.context) properties.context = finding.context;
  if (finding.package) properties.package = finding.package;
  if (finding.packageName) properties.packageName = finding.packageName;
  if (finding.installedVersion) properties.installedVersion = finding.installedVersion;
  if (finding.fixedVersion) properties.fixedVersion = finding.fixedVersion;
  if (finding.cwe && finding.cwe.length > 0) properties.cwe = finding.cwe;
  if (finding.owasp && finding.owasp.length > 0) properties.owasp = finding.owasp;
  result.properties = properties;

  return result;
}

function buildRules(findings: NormalizedFinding[]): SarifReportingDescriptor[] {
  const seen = new Map<string, { rule: SarifReportingDescriptor; worst: Severity }>();
  for (const f of findings) {
    const existing = seen.get(f.ruleId);
    if (existing) {
      // A rule's default is its worst result, so one critical hit is not hidden
      // behind a first-seen high one.
      if (SEVERITY_ORDER.indexOf(f.severity) < SEVERITY_ORDER.indexOf(existing.worst)) existing.worst = f.severity;
      continue;
    }
    const tags = [...(f.cwe ?? []), ...(f.owasp ?? [])];
    seen.set(f.ruleId, {
      worst: f.severity,
      rule: {
        id: f.ruleId,
        shortDescription: { text: f.message },
        ...(f.fix ? { help: { text: f.fix } } : {}),
        ...(tags.length > 0 ? { properties: { tags } } : {}),
      },
    });
  }
  return [...seen.values()].map(({ rule, worst }) => ({
    ...rule,
    defaultConfiguration: { level: aegisSeverityToSarifLevel(worst) },
    properties: { ...(rule.properties ?? {}), "security-severity": SECURITY_SEVERITY[worst] },
  }));
}

function driverFor(name: string, run: ScannerRun | undefined, aegisVersion: string, rules: SarifReportingDescriptor[]): SarifToolComponent {
  const builtin = run?.version === "builtin" || (!run && !TOOL_URIS[name] && name !== AEGIS_NAME);
  const version = builtin || name === AEGIS_NAME ? aegisVersion : run?.version ?? "unknown";
  return {
    name,
    ...(SEMVER.test(version) ? { semanticVersion: version } : {}),
    version,
    informationUri: TOOL_URIS[name] ?? AEGIS_URI,
    rules,
    properties: {
      orchestrator: AEGIS_NAME,
      orchestratorVersion: aegisVersion,
      ...(builtin ? { builtin: true } : {}),
    },
  };
}

function invocationFor(run: ScannerRun | undefined, startTimeUtc: string | undefined): SarifInvocation[] | undefined {
  if (!run && !startTimeUtc) return undefined;
  const notifications = [
    ...(run?.error ? [{ level: "error" as const, message: { text: run.error } }] : []),
    ...(run?.warning ? [{ level: "warning" as const, message: { text: run.warning } }] : []),
  ];
  return [
    {
      executionSuccessful: run ? run.status === "ok" || run.status === "cached" || run.status === "nothing-to-scan" : true,
      ...(startTimeUtc ? { startTimeUtc } : {}),
      ...(notifications.length > 0 ? { toolExecutionNotifications: notifications } : {}),
      ...(run ? { properties: { status: run.status, durationMs: Math.round(run.durationMs) } } : {}),
    },
  ];
}

export type SarifOptions = {
  /** Every tool's run record (version, status, error, warning). Skipped tools get no SARIF run. */
  tools?: ScannerRun[];
  /** ISO-8601 UTC scan start, copied into each run's invocation. */
  startTimeUtc?: string;
};

/**
 * Builds a SARIF 2.1.0 log from (de-duplicated) findings: **one run per tool**,
 * with that tool's own name and version as the driver, so a consumer can tell
 * Semgrep from Trivy from a built-in rule. A finding several tools reported
 * appears once, in its primary tool's run, with every tool in
 * `properties.tools`. Aegis's own severity (critical vs high) is kept in
 * `properties.severity` and `security-severity`.
 *
 * Tools that ran and found nothing still get an empty run (their clean result
 * is information); skipped tools get none. With no tool list and no findings
 * the log has a single empty `aegis-security-agent` run.
 */
export function findingsToSarif(findings: NormalizedFinding[], aegisVersion: string, options?: SarifOptions): SarifLog {
  const ran = (options?.tools ?? []).filter((t) => t.status !== "skipped");
  const byTool = new Map<string, NormalizedFinding[]>();
  for (const t of ran) byTool.set(t.name, []);
  for (const f of findings) {
    const list = byTool.get(f.scanner) ?? [];
    list.push(f);
    byTool.set(f.scanner, list);
  }

  const runs: SarifRun[] = [...byTool.entries()].map(([name, toolFindings]) => {
    const run = ran.find((t) => t.name === name);
    const invocations = invocationFor(run, options?.startTimeUtc);
    return {
      tool: { driver: driverFor(name, run, aegisVersion, buildRules(toolFindings)) },
      results: toolFindings.map(findingToResult),
      ...(invocations ? { invocations } : {}),
    };
  });

  if (runs.length === 0) {
    const invocations = invocationFor(undefined, options?.startTimeUtc);
    runs.push({
      tool: { driver: driverFor(AEGIS_NAME, undefined, aegisVersion, []) },
      results: [],
      ...(invocations ? { invocations } : {}),
    });
  }

  return { $schema: SARIF_SCHEMA, version: "2.1.0", runs };
}
