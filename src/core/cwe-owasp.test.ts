import { describe, expect, test } from "bun:test";

import { CWE_TO_OWASP_2021, owaspForCwes, withOwaspFromCwe } from "./cwe-owasp.ts";
import type { NormalizedFinding } from "./findings.ts";
import { OWASP_2021 } from "./rule-taxonomy.ts";

const base: NormalizedFinding = { scanner: "njsscan", ruleId: "njsscan/x", message: "x", severity: "high" };

describe("CWE → OWASP Top 10:2021", () => {
  test("covers all ten categories, each CWE in exactly one", () => {
    expect(new Set(CWE_TO_OWASP_2021.values())).toEqual(new Set(Object.values(OWASP_2021)));
    // A Map would silently keep the last of two categories for one CWE; the
    // flat count catches a CWE transcribed into two lists.
    expect(CWE_TO_OWASP_2021.size).toBe(34 + 29 + 33 + 40 + 20 + 3 + 22 + 10 + 4 + 1);
  });

  test("maps well-known CWEs", () => {
    expect(owaspForCwes(["CWE-79"])).toEqual([OWASP_2021.A03]);
    expect(owaspForCwes(["CWE-22"])).toEqual([OWASP_2021.A01]);
    expect(owaspForCwes(["CWE-327"])).toEqual([OWASP_2021.A02]);
    expect(owaspForCwes(["CWE-798"])).toEqual([OWASP_2021.A07]);
    expect(owaspForCwes(["CWE-502"])).toEqual([OWASP_2021.A08]);
    expect(owaspForCwes(["CWE-611"])).toEqual([OWASP_2021.A05]);
    expect(owaspForCwes(["CWE-918"])).toEqual([OWASP_2021.A10]);
  });

  test("de-duplicates, keeps CWE order, ignores unmapped ids and case", () => {
    expect(owaspForCwes(["cwe-89", "CWE-1051", "CWE-78", "CWE-22"])).toEqual([OWASP_2021.A03, OWASP_2021.A01]);
    expect(owaspForCwes([])).toEqual([]);
  });
});

describe("withOwaspFromCwe", () => {
  test("labels a finding that has a CWE but no OWASP", () => {
    expect(withOwaspFromCwe({ ...base, cwe: ["CWE-79"] }).owasp).toEqual([OWASP_2021.A03]);
  });

  test("keeps a tool's own OWASP labels", () => {
    const semgrep = { ...base, scanner: "semgrep" as const, cwe: ["CWE-79"], owasp: ["A07:2017 - Cross-Site Scripting (XSS)"] };
    expect(withOwaspFromCwe(semgrep)).toBe(semgrep);
  });

  test("returns the finding unchanged when nothing maps", () => {
    const f = { ...base, cwe: ["CWE-1051"] };
    expect(withOwaspFromCwe(f)).toBe(f);
    expect(withOwaspFromCwe(base)).toBe(base);
  });

  test("a vulnerable dependency is A06 first, then its advisory's categories", () => {
    const dep: NormalizedFinding = {
      ...base,
      scanner: "trivy",
      ruleId: "CVE-2024-0001",
      packageName: "lodash",
      installedVersion: "4.17.20",
      cwe: ["CWE-1321", "CWE-79"],
    };
    expect(withOwaspFromCwe(dep).owasp).toEqual([OWASP_2021.A06, OWASP_2021.A03]);
    expect(withOwaspFromCwe({ ...dep, cwe: undefined }).owasp).toEqual([OWASP_2021.A06]);
  });

  test("a Trivy misconfiguration (no package) is not labelled A06", () => {
    const misconfig: NormalizedFinding = { ...base, scanner: "trivy", ruleId: "AVD-DS-0002", cwe: ["CWE-250"] };
    expect(withOwaspFromCwe(misconfig)).toBe(misconfig);
  });
});
