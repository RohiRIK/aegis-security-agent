import { describe, expect, test } from "bun:test";

import { scanContent, scanPath } from "./builtin-scan.ts";
import { isSameFinding } from "./dedupe.ts";
import type { NormalizedFinding } from "./findings.ts";
import { PATH_RULES, PATTERN_RULES } from "./patterns.ts";
import { OWASP_2021, RULE_TAXONOMY, taxonomyFor } from "./rule-taxonomy.ts";

const ALL_RULES = [...PATTERN_RULES, ...PATH_RULES].map((r) => ({ scanner: r.scanner, ruleId: `${r.scanner}/${r.id}` }));
const OWASP_LABELS = new Set<string>(Object.values(OWASP_2021));

describe("built-in rule taxonomy", () => {
  test("every built-in rule has at least one well-formed CWE id", () => {
    const missing = ALL_RULES.filter(({ ruleId }) => !RULE_TAXONOMY[ruleId] || RULE_TAXONOMY[ruleId]!.cwe.length === 0);
    expect(missing.map((r) => r.ruleId)).toEqual([]);
    for (const { ruleId } of ALL_RULES) {
      for (const cwe of RULE_TAXONOMY[ruleId]!.cwe) expect(cwe).toMatch(/^CWE-\d+$/);
    }
  });

  test("no entry names a rule that does not exist", () => {
    const known = new Set(ALL_RULES.map((r) => r.ruleId));
    expect(Object.keys(RULE_TAXONOMY).filter((id) => !known.has(id))).toEqual([]);
  });

  test("OWASP labels are Top 10:2021 categories in Semgrep's format", () => {
    for (const [ruleId, entry] of Object.entries(RULE_TAXONOMY)) {
      for (const label of entry.owasp) expect({ ruleId, label, known: OWASP_LABELS.has(label) }).toEqual({ ruleId, label, known: true });
    }
  });

  test("CWE-798 is exactly the secret family, so path context's secret check is unchanged", () => {
    for (const { scanner, ruleId } of ALL_RULES) {
      expect({ ruleId, secret: RULE_TAXONOMY[ruleId]!.cwe.includes("CWE-798") }).toEqual({
        ruleId,
        secret: scanner === "gitleaks-replacement",
      });
    }
  });

  test("taxonomyFor returns copies, and nothing for an unknown rule", () => {
    const a = taxonomyFor("weak-crypto/weak-hash-md5");
    a.cwe!.push("CWE-1");
    expect(taxonomyFor("weak-crypto/weak-hash-md5").cwe).toEqual(["CWE-328", "CWE-327"]);
    expect(taxonomyFor("nope/nope")).toEqual({});
    expect(taxonomyFor("hardcoded-ip/hardcoded-ipv4")).toEqual({ cwe: ["CWE-1051"] });
  });
});

describe("built-in findings carry the taxonomy", () => {
  test("a content rule's finding has its CWE and OWASP labels", () => {
    const findings = scanContent("app.py", "data = pickle.loads(blob)\n");
    const hit = findings.find((f) => f.ruleId === "custom-patterns/python-pickle-load");
    expect(hit?.cwe).toEqual(["CWE-502"]);
    expect(hit?.owasp).toEqual([OWASP_2021.A08]);
  });

  test("a weak-crypto finding has its CWE and OWASP labels", () => {
    const hit = scanContent("a.ts", `const h = crypto.createHash("md5");\n`).find((f) => f.ruleId === "weak-crypto/weak-hash-md5");
    expect(hit?.cwe).toEqual(["CWE-328", "CWE-327"]);
    expect(hit?.owasp).toEqual([OWASP_2021.A02]);
  });

  test("a path rule's finding has its CWE and OWASP labels", () => {
    const [hit] = scanPath("deploy/.env.production");
    expect(hit?.ruleId).toBe("gitleaks-replacement/committed-env-file");
    expect(hit?.cwe).toEqual(["CWE-798", "CWE-540"]);
    expect(hit?.owasp).toEqual([OWASP_2021.A07]);
  });

  test("a built-in hit now merges with Semgrep's hit on the same line by CWE", () => {
    const builtin = scanContent("a.ts", `const h = crypto.createHash("md5");\n`).find((f) => f.ruleId === "weak-crypto/weak-hash-md5")!;
    const semgrep: NormalizedFinding = {
      scanner: "semgrep",
      ruleId: "javascript.lang.security.audit.md5-used-as-password",
      message: "md5",
      severity: "medium",
      location: { file: "a.ts", startLine: 1 },
      cwe: ["CWE-327"],
    };
    expect(isSameFinding(builtin, semgrep)).toBe(true);
  });
});
