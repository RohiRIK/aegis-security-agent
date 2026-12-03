import type { NormalizedFinding, Severity } from "../core/findings.ts";
import type {
  SarifLog,
  SarifResult,
  SarifLevel,
  SarifReportingDescriptor,
  SarifInvocation,
  SarifLocation,
} from "./types.ts";

const SARIF_SCHEMA =
  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json";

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

function findingToResult(finding: NormalizedFinding): SarifResult {
  const result: SarifResult = {
    ruleId: finding.ruleId,
    level: aegisSeverityToSarifLevel(finding.severity),
    message: { text: finding.message },
  };

  if (finding.location) {
    const loc: SarifLocation = {
      physicalLocation: {
        artifactLocation: { uri: finding.location.file },
        ...(finding.location.startLine != null
          ? {
              region: {
                startLine: finding.location.startLine,
                ...(finding.location.endLine != null ? { endLine: finding.location.endLine } : {}),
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

  const properties: Record<string, unknown> = {};
  if (finding.package) properties.package = finding.package;
  if (finding.cwe && finding.cwe.length > 0) properties.cwe = finding.cwe;
  if (finding.owasp && finding.owasp.length > 0) properties.owasp = finding.owasp;
  properties.tools = finding.tools && finding.tools.length > 0 ? finding.tools : [finding.scanner];
  result.properties = properties;

  return result;
}

function buildRules(findings: NormalizedFinding[]): SarifReportingDescriptor[] {
  const seen = new Map<string, SarifReportingDescriptor>();
  for (const f of findings) {
    if (!seen.has(f.ruleId)) {
      const tags = [...(f.cwe ?? [])];
      seen.set(f.ruleId, {
        id: f.ruleId,
        shortDescription: { text: f.message },
        defaultConfiguration: { level: aegisSeverityToSarifLevel(f.severity) },
        ...(f.fix ? { help: { text: f.fix } } : {}),
        ...(tags.length > 0 ? { properties: { tags } } : {}),
      });
    }
  }
  return [...seen.values()];
}

/** Builds a SARIF 2.1.0 log from (de-duplicated) findings. */
export function findingsToSarif(
  findings: NormalizedFinding[],
  packageVersion: string,
  invocations?: SarifInvocation[],
): SarifLog {
  const results = findings.map(findingToResult);
  const rules = buildRules(findings);

  return {
    $schema: SARIF_SCHEMA,
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "aegis-security-agent",
            semanticVersion: packageVersion,
            informationUri: "https://github.com/RohiRIK/aegis-security-agent",
            rules,
          },
        },
        results,
        ...(invocations ? { invocations } : {}),
      },
    ],
  };
}
