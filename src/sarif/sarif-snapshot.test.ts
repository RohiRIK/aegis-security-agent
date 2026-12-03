import { describe, expect, test } from "bun:test";
import { findingsToSarif } from "./builder.ts";
import { EMPTY_FINDINGS, MIXED_SEMGREP_TRIVY_FINDINGS } from "./fixtures.ts";

describe("SARIF golden output", () => {
  test("mixed Semgrep + Trivy findings", () => {
    expect(findingsToSarif(MIXED_SEMGREP_TRIVY_FINDINGS, "0.3.0")).toMatchSnapshot();
  });

  test("no findings — valid SARIF with no results", () => {
    expect(findingsToSarif(EMPTY_FINDINGS, "0.3.0")).toMatchSnapshot();
  });

  test("SARIF structure validity", () => {
    const sarif = findingsToSarif(MIXED_SEMGREP_TRIVY_FINDINGS, "0.3.0");
    expect(sarif.$schema).toContain("sarif-schema-2.1.0");
    expect(sarif.version).toBe("2.1.0");
    expect(sarif.runs).toHaveLength(1);
    const run = sarif.runs[0]!;
    expect(run.tool.driver.name).toBe("aegis-security-agent");
    expect(run.tool.driver.semanticVersion).toBe("0.3.0");
    expect(run.results).toHaveLength(3);
    expect(run.tool.driver.rules.map((r) => r.id).sort()).toEqual(
      ["CVE-2021-23337", "semgrep/jwt-hardcoded-secret", "semgrep/sql-injection"],
    );
  });
});
