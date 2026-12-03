import { describe, expect, test } from "bun:test";
import { findingsToSarif } from "./builder.ts";
import { MIXED_SEMGREP_TRIVY_FINDINGS as findings } from "./fixtures.ts";

const semgrep = findings.filter((f) => f.scanner === "semgrep");
const trivy = findings.filter((f) => f.scanner === "trivy");

describe("findingsToSarif", () => {
  test("returns a valid SarifLog for no findings", () => {
    const sarif = findingsToSarif([], "0.3.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
    expect(sarif.runs[0]?.results).toEqual([]);
    expect(sarif.runs[0]?.tool.driver.rules).toEqual([]);
  });

  test("maps each finding to one result", () => {
    const sarif = findingsToSarif(semgrep, "0.3.0");
    expect(sarif.runs[0]?.results).toHaveLength(2);
    expect(sarif.runs[0]?.results[0]?.ruleId).toBe("semgrep/jwt-hardcoded-secret");
    expect(sarif.runs[0]?.results[0]?.message.text).toBe("Hardcoded JWT secret");
  });

  test("extracts unique rules", () => {
    const sarif = findingsToSarif([...findings, ...semgrep], "0.3.0");
    expect(sarif.runs[0]?.tool.driver.rules).toHaveLength(3);
  });

  test("maps severity to SARIF level", () => {
    const sarif = findingsToSarif(findings, "0.3.0");
    const results = sarif.runs[0]?.results ?? [];
    expect(results.find((r) => r.ruleId === "semgrep/jwt-hardcoded-secret")?.level).toBe("error");
    expect(results.find((r) => r.ruleId === "CVE-2021-23337")?.level).toBe("error");
    const medium = findingsToSarif([{ ...semgrep[0]!, severity: "medium" }], "0.3.0");
    expect(medium.runs[0]?.results[0]?.level).toBe("warning");
    const low = findingsToSarif([{ ...semgrep[0]!, severity: "low" }], "0.3.0");
    expect(low.runs[0]?.results[0]?.level).toBe("note");
  });

  test("includes location, startLine and endLine", () => {
    const sarif = findingsToSarif(semgrep, "0.3.0");
    const first = sarif.runs[0]?.results[0];
    expect(first?.locations?.[0]?.physicalLocation.artifactLocation.uri).toBe("src/auth.ts");
    expect(first?.locations?.[0]?.physicalLocation.region?.startLine).toBe(42);
    expect(sarif.runs[0]?.results[1]?.locations?.[0]?.physicalLocation.region?.endLine).toBe(90);
  });

  test("omits region when a finding has a file but no line", () => {
    const sarif = findingsToSarif(trivy, "0.3.0");
    expect(sarif.runs[0]?.results[0]?.locations?.[0]?.physicalLocation.region).toBeUndefined();
  });

  test("also emits partialFingerprints (what GitHub code scanning matches on)", () => {
    const r = findingsToSarif([semgrep[0]!], "1.0.0").runs[0]!.results[0]!;
    expect(r.partialFingerprints?.["aegis/v2"]).toBe(r.fingerprints?.["aegis/v2"]);
  });

  test("uses the aegis/v2 fingerprint key", () => {
    const sarif = findingsToSarif(semgrep, "0.3.0");
    expect(sarif.runs[0]?.results[0]?.fingerprints?.["aegis/v2"]).toBe("abc123def456");
  });

  test("carries package, CWE, OWASP and contributing tools as properties", () => {
    const sarif = findingsToSarif(findings, "0.3.0");
    const results = sarif.runs[0]?.results ?? [];
    expect(results.find((r) => r.ruleId === "CVE-2021-23337")?.properties?.package).toBe("lodash");
    const jwt = results.find((r) => r.ruleId === "semgrep/jwt-hardcoded-secret");
    expect(jwt?.properties?.cwe).toEqual(["CWE-798"]);
    expect(jwt?.properties?.tools).toEqual(["semgrep", "trufflehog"]);
    const rule = sarif.runs[0]?.tool.driver.rules.find((r) => r.id === "semgrep/sql-injection");
    expect(rule?.properties?.tags).toEqual(["CWE-89"]);
  });

  test("falls back to the finding's own scanner when tools is unset", () => {
    const sarif = findingsToSarif([{ ...semgrep[1]!, tools: undefined }], "0.3.0");
    expect(sarif.runs[0]?.results[0]?.properties?.tools).toEqual(["semgrep"]);
  });

  test("sets tool.driver.name and semanticVersion", () => {
    const sarif = findingsToSarif([], "0.3.0");
    expect(sarif.runs[0]?.tool.driver.name).toBe("aegis-security-agent");
    expect(sarif.runs[0]?.tool.driver.semanticVersion).toBe("0.3.0");
  });

  test("includes invocations only when given", () => {
    expect(findingsToSarif(semgrep, "0.3.0").runs[0]?.invocations).toBeUndefined();
    const sarif = findingsToSarif(semgrep, "0.3.0", [{ executionSuccessful: true, startTimeUtc: "2026-01-01T00:00:00.000Z" }]);
    expect(sarif.runs[0]?.invocations?.[0]?.startTimeUtc).toBe("2026-01-01T00:00:00.000Z");
  });

  test("never serializes secretHash", () => {
    const sarif = findingsToSarif([{ ...semgrep[0]!, secretHash: "deadbeef" }], "0.3.0");
    expect(JSON.stringify(sarif)).not.toContain("deadbeef");
  });
});
