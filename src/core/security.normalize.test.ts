import { describe, expect, test } from "bun:test";
import {
  extractCweIds,
  parseSemgrepFindings,
  semgrepToNormalized,
  trivyToNormalized,
  trufflehogToNormalized,
} from "./security.ts";

describe("trufflehogToNormalized", () => {
  test("verified secret → critical, no raw value leaked", () => {
    const line = JSON.stringify({
      DetectorName: "AWS",
      Verified: true,
      Raw: "AKIAEXAMPLE-should-not-appear",
      SourceMetadata: { Data: { Filesystem: { file: "src/config.ts", line: 12 } } },
    });
    const [f] = trufflehogToNormalized(line);
    expect(f?.severity).toBe("critical");
    expect(f?.ruleId).toBe("trufflehog/AWS");
    expect(f?.location).toEqual({ file: "src/config.ts", startLine: 12 });
    expect(JSON.stringify(f)).not.toContain("AKIAEXAMPLE");
  });

  test("unverified → high", () => {
    const line = JSON.stringify({ DetectorName: "Generic", Verified: false });
    const [f] = trufflehogToNormalized(line);
    expect(f?.severity).toBe("high");
  });

  test("ignores blank lines and non-JSON", () => {
    const out = "\ngarbage\n" + JSON.stringify({ DetectorName: "Stripe", Verified: true }) + "\n";
    expect(trufflehogToNormalized(out)).toHaveLength(1);
  });

  test("skips objects without a detector", () => {
    expect(trufflehogToNormalized(JSON.stringify({ Verified: true }))).toHaveLength(0);
  });
});

describe("semgrepToNormalized per-file path", () => {
  test("uses result.path from a directory scan", () => {
    const stdout = JSON.stringify({
      results: [
        { check_id: "rule.a", path: "a/one.ts", extra: { severity: "ERROR", message: "x" }, start: { line: 3 } },
        { check_id: "rule.b", path: "b/two.ts", extra: { severity: "ERROR", message: "y" }, start: { line: 7 } },
      ],
    });
    const findings = semgrepToNormalized(parseSemgrepFindings(stdout), "/scan/root");
    expect(findings.map((f) => f.location?.file)).toEqual(["a/one.ts", "b/two.ts"]);
  });

  test("falls back to filePath when result.path absent", () => {
    const stdout = JSON.stringify({
      results: [{ check_id: "r", extra: { severity: "ERROR", message: "x" }, start: { line: 1 } }],
    });
    const [f] = semgrepToNormalized(parseSemgrepFindings(stdout), "single.ts");
    expect(f?.location?.file).toBe("single.ts");
  });
});

describe("slice 4 normalizer metadata", () => {
  test("Semgrep CWE and OWASP come from rule metadata", () => {
    const stdout = JSON.stringify({
      results: [{
        check_id: "r.xss",
        path: "/repo/a.js",
        start: { line: 3 },
        extra: {
          severity: "ERROR",
          message: "xss",
          metadata: { cwe: ["CWE-79: Improper Neutralization"], owasp: ["A03:2021 - Injection"] },
        },
      }],
    });
    const [f] = semgrepToNormalized(parseSemgrepFindings(stdout), "/repo");
    expect(f?.cwe).toEqual(["CWE-79"]);
    expect(f?.owasp).toEqual(["A03:2021 - Injection"]);
  });

  test("extractCweIds normalizes case and de-duplicates", () => {
    expect(extractCweIds(["cwe-79", "CWE-79: x", "CWE-89"])).toEqual(["CWE-79", "CWE-89"]);
    expect(extractCweIds("CWE-22")).toEqual(["CWE-22"]);
    expect(extractCweIds(undefined)).toEqual([]);
  });

  test("Trivy findings carry the lockfile, installed version, fix and CWE", () => {
    const stdout = JSON.stringify({
      Results: [{
        Target: "package-lock.json",
        Vulnerabilities: [{
          VulnerabilityID: "CVE-2024-45590",
          PkgName: "body-parser",
          InstalledVersion: "1.18.3",
          FixedVersion: "1.20.3",
          Severity: "HIGH",
          CweIDs: ["CWE-405"],
          Title: "body-parser DoS",
        }],
      }],
    });
    const [f] = trivyToNormalized(stdout, "");
    expect(f?.location).toEqual({ file: "package-lock.json" });
    expect(f?.package).toBe("body-parser@1.18.3");
    expect(f?.fix).toBe("Upgrade body-parser to 1.20.3 or later.");
    expect(f?.cwe).toEqual(["CWE-405"]);
  });

  test("TruffleHog: CWE-798, in-memory secret hash, no plaintext, verification wording", () => {
    const line = JSON.stringify({ DetectorName: "AWS", Verified: false, Raw: "AKIA-plaintext-value" });
    const [off] = trufflehogToNormalized(line);
    expect(off?.cwe).toEqual(["CWE-798"]);
    expect(off?.secretHash).toMatch(/^[0-9a-f]{64}$/);
    expect(off?.message).toContain("not verified; verification is off");
    expect(JSON.stringify({ ...off, secretHash: undefined })).not.toContain("AKIA-plaintext-value");
    const [on] = trufflehogToNormalized(line, { verification: true });
    expect(on?.message).toBe("Unverified secret detected: AWS");
  });
});
