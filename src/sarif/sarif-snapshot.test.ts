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
    expect(sarif.runs.map((r) => r.tool.driver.name)).toEqual(["semgrep", "trivy"]);
    for (const run of sarif.runs) {
      expect(run.tool.driver.properties?.orchestrator).toBe("aegis-security-agent");
      for (const r of run.results) expect(r.properties?.scanner).toBe(run.tool.driver.name);
    }
    expect(sarif.runs.flatMap((r) => r.results)).toHaveLength(3);
    expect(sarif.runs.flatMap((r) => r.tool.driver.rules.map((x) => x.id)).sort()).toEqual(
      ["CVE-2021-23337", "semgrep/jwt-hardcoded-secret", "semgrep/sql-injection"],
    );
  });
});
