import { describe, expect, test } from "bun:test";
import type { ScannerRun } from "../report/types.ts";
import { SECURITY_SEVERITY, SRCROOT, findingsToSarif } from "./builder.ts";
import { MIXED_SEMGREP_TRIVY_FINDINGS as findings } from "./fixtures.ts";

const semgrep = findings.filter((f) => f.scanner === "semgrep");
const trivy = findings.filter((f) => f.scanner === "trivy");

const TOOLS: ScannerRun[] = [
  { name: "semgrep", version: "1.158.0", status: "ok", durationMs: 9500.4 },
  { name: "trivy", version: "0.70.0", status: "ok", durationMs: 126 },
  { name: "trufflehog", version: "3.95.2", status: "timeout", durationMs: 90000, error: "timed out after 90s" },
  { name: "gitleaks", version: "not installed", status: "skipped", durationMs: 0, installHint: "brew install gitleaks" },
  { name: "hardcoded-ip", version: "builtin", status: "ok", durationMs: 33 },
];

const runOf = (sarif: ReturnType<typeof findingsToSarif>, name: string) => sarif.runs.find((r) => r.tool.driver.name === name);

describe("findingsToSarif", () => {
  test("returns a valid SarifLog with one empty Aegis run when there is nothing at all", () => {
    const sarif = findingsToSarif([], "0.3.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]?.tool.driver.name).toBe("aegis-security-agent");
    expect(sarif.runs[0]?.tool.driver.semanticVersion).toBe("0.3.0");
    expect(sarif.runs[0]?.results).toEqual([]);
    expect(sarif.runs[0]?.tool.driver.rules).toEqual([]);
  });

  test("emits one run per tool, each driver named after that tool", () => {
    const sarif = findingsToSarif(findings, "0.3.0");
    expect(sarif.runs.map((r) => r.tool.driver.name)).toEqual(["semgrep", "trivy"]);
    expect(runOf(sarif, "semgrep")?.results.map((r) => r.ruleId)).toEqual(["semgrep/jwt-hardcoded-secret", "semgrep/sql-injection"]);
    expect(runOf(sarif, "trivy")?.results.map((r) => r.ruleId)).toEqual(["CVE-2021-23337"]);
    expect(runOf(sarif, "semgrep")?.tool.driver.properties?.orchestrator).toBe("aegis-security-agent");
  });

  test("uses each tool's own version; built-ins carry the Aegis version", () => {
    const sarif = findingsToSarif(
      [...findings, { scanner: "hardcoded-ip", ruleId: "hardcoded-ip/hardcoded-ipv4", message: "ip", severity: "low", location: { file: "a.ts", startLine: 1 } }],
      "1.0.0",
      { tools: TOOLS },
    );
    expect(runOf(sarif, "semgrep")?.tool.driver.version).toBe("1.158.0");
    expect(runOf(sarif, "semgrep")?.tool.driver.semanticVersion).toBe("1.158.0");
    expect(runOf(sarif, "trivy")?.tool.driver.version).toBe("0.70.0");
    expect(runOf(sarif, "hardcoded-ip")?.tool.driver.version).toBe("1.0.0");
    expect(runOf(sarif, "hardcoded-ip")?.tool.driver.properties?.builtin).toBe(true);
  });

  test("tools that ran clean get an empty run; skipped tools get none; failures carry a notification", () => {
    const sarif = findingsToSarif(semgrep, "1.0.0", { tools: TOOLS, startTimeUtc: "2026-12-04T00:00:00.000Z" });
    expect(sarif.runs.map((r) => r.tool.driver.name)).toEqual(["semgrep", "trivy", "trufflehog", "hardcoded-ip"]);
    expect(runOf(sarif, "trivy")?.results).toEqual([]);
    expect(runOf(sarif, "gitleaks")).toBeUndefined();
    const th = runOf(sarif, "trufflehog")?.invocations?.[0];
    expect(th?.executionSuccessful).toBe(false);
    expect(th?.toolExecutionNotifications?.[0]?.message.text).toBe("timed out after 90s");
    expect(runOf(sarif, "semgrep")?.invocations?.[0]?.startTimeUtc).toBe("2026-12-04T00:00:00.000Z");
    expect(runOf(sarif, "semgrep")?.invocations?.[0]?.properties?.durationMs).toBe(9500);
  });

  test("a tool warning becomes a warning notification on a successful invocation", () => {
    const tools: ScannerRun[] = [{ name: "semgrep", version: "1.158.0", status: "ok", durationMs: 1, warning: "PartialParsing in 2 file(s)" }];
    const inv = findingsToSarif([], "1.0.0", { tools }).runs[0]?.invocations?.[0];
    expect(inv?.executionSuccessful).toBe(true);
    expect(inv?.toolExecutionNotifications).toEqual([{ level: "warning", message: { text: "PartialParsing in 2 file(s)" } }]);
  });

  test("every result names its scanner and every contributing tool", () => {
    const sarif = findingsToSarif(findings, "0.3.0");
    const jwt = runOf(sarif, "semgrep")?.results[0];
    expect(jwt?.properties?.scanner).toBe("semgrep");
    expect(jwt?.properties?.tools).toEqual(["semgrep", "trufflehog"]);
    expect(runOf(sarif, "trivy")?.results[0]?.properties?.scanner).toBe("trivy");
  });

  test("keeps Aegis severity: critical and high are both `error` but differ in severity and security-severity", () => {
    const sarif = findingsToSarif(findings, "0.3.0");
    const cve = runOf(sarif, "trivy")?.results[0];
    const jwt = runOf(sarif, "semgrep")?.results[0];
    expect(cve?.level).toBe("error");
    expect(jwt?.level).toBe("error");
    expect(cve?.properties?.severity).toBe("critical");
    expect(jwt?.properties?.severity).toBe("high");
    expect(cve?.properties?.["security-severity"]).toBe(SECURITY_SEVERITY.critical);
    expect(runOf(sarif, "trivy")?.tool.driver.rules[0]?.properties?.["security-severity"]).toBe("9.5");
    const medium = findingsToSarif([{ ...semgrep[0]!, severity: "medium" }], "0.3.0");
    expect(medium.runs[0]?.results[0]?.level).toBe("warning");
    const low = findingsToSarif([{ ...semgrep[0]!, severity: "low" }], "0.3.0");
    expect(low.runs[0]?.results[0]?.level).toBe("note");
  });

  test("a rule's default level and security-severity follow its worst result", () => {
    const sarif = findingsToSarif(
      [
        { ...semgrep[1]!, severity: "medium" },
        { ...semgrep[1]!, severity: "critical", location: { file: "src/b.ts", startLine: 1 }, fingerprint: "x" },
      ],
      "0.3.0",
    );
    const rule = sarif.runs[0]?.tool.driver.rules[0];
    expect(rule?.defaultConfiguration?.level).toBe("error");
    expect(rule?.properties?.["security-severity"]).toBe("9.5");
    expect(rule?.properties?.tags).toEqual(["CWE-89"]);
  });

  test("a rule's tags carry its OWASP labels after its CWE ids", () => {
    const rule = findingsToSarif([semgrep[0]!], "0.3.0").runs[0]?.tool.driver.rules[0];
    expect(rule?.properties?.tags).toEqual(["CWE-798", "A07:2021 - Identification and Authentication Failures"]);
  });

  test("Trivy results carry the lockfile location plus package, installed and fixed version", () => {
    const sarif = findingsToSarif(
      [{ ...trivy[0]!, packageName: "lodash", installedVersion: "4.17.20", fixedVersion: "4.17.21", package: "lodash@4.17.20" }],
      "0.3.0",
    );
    const r = sarif.runs[0]?.results[0];
    expect(r?.locations?.[0]?.physicalLocation.artifactLocation).toEqual({ uri: "package-lock.json", uriBaseId: SRCROOT });
    expect(r?.locations?.[0]?.physicalLocation.region).toBeUndefined();
    expect(r?.properties).toMatchObject({ package: "lodash@4.17.20", packageName: "lodash", installedVersion: "4.17.20", fixedVersion: "4.17.21" });
  });

  test("repo-relative URIs use %SRCROOT%; a path outside the root stays absolute without a base", () => {
    const sarif = findingsToSarif([semgrep[0]!, { ...semgrep[1]!, location: { file: "/etc/other dir/x.ts", startLine: 3 } }], "0.3.0");
    const [inside, outside] = sarif.runs[0]!.results;
    expect(inside?.locations?.[0]?.physicalLocation.artifactLocation).toEqual({ uri: "src/auth.ts", uriBaseId: SRCROOT });
    expect(outside?.locations?.[0]?.physicalLocation.artifactLocation).toEqual({ uri: "file:///etc/other%20dir/x.ts" });
  });

  test("includes startLine and endLine; drops a non-positive line and an inverted endLine", () => {
    const sarif = findingsToSarif(semgrep, "0.3.0");
    const first = sarif.runs[0]?.results[0];
    expect(first?.locations?.[0]?.physicalLocation.region?.startLine).toBe(42);
    expect(sarif.runs[0]?.results[1]?.locations?.[0]?.physicalLocation.region?.endLine).toBe(90);
    const zero = findingsToSarif([{ ...semgrep[0]!, location: { file: "a.ts", startLine: 0 } }], "0.3.0");
    expect(zero.runs[0]?.results[0]?.locations?.[0]?.physicalLocation.region).toBeUndefined();
    const inverted = findingsToSarif([{ ...semgrep[0]!, location: { file: "a.ts", startLine: 9, endLine: 2 } }], "0.3.0");
    expect(inverted.runs[0]?.results[0]?.locations?.[0]?.physicalLocation.region).toEqual({ startLine: 9 });
  });

  test("marks test-path findings with context and the pre-cap severity", () => {
    const sarif = findingsToSarif([{ ...semgrep[0]!, severity: "low", context: "test", originalSeverity: "high" }], "0.3.0");
    expect(sarif.runs[0]?.results[0]?.properties).toMatchObject({ severity: "low", context: "test", originalSeverity: "high" });
  });

  test("also emits partialFingerprints (what GitHub code scanning matches on)", () => {
    const r = findingsToSarif([semgrep[0]!], "1.0.0").runs[0]!.results[0]!;
    expect(r.partialFingerprints?.["aegis/v2"]).toBe(r.fingerprints?.["aegis/v2"]);
  });

  test("uses the aegis/v2 fingerprint key and carries CWE/OWASP", () => {
    const sarif = findingsToSarif(semgrep, "0.3.0");
    expect(sarif.runs[0]?.results[0]?.fingerprints?.["aegis/v2"]).toBe("abc123def456");
    expect(sarif.runs[0]?.results[0]?.properties?.cwe).toEqual(["CWE-798"]);
    expect(sarif.runs[0]?.results[0]?.properties?.owasp).toHaveLength(1);
  });

  test("falls back to the finding's own scanner when tools is unset", () => {
    const sarif = findingsToSarif([{ ...semgrep[1]!, tools: undefined }], "0.3.0");
    expect(sarif.runs[0]?.results[0]?.properties?.tools).toEqual(["semgrep"]);
  });

  test("never serializes secretHash", () => {
    const sarif = findingsToSarif([{ ...semgrep[0]!, secretHash: "deadbeef" }], "0.3.0");
    expect(JSON.stringify(sarif)).not.toContain("deadbeef");
  });
});
