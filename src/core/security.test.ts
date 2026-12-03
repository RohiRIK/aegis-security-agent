import { describe, expect, test } from "bun:test";

import {
  hashSecret,
  semgrepToNormalized,
  semgrepWarnings,
  trivyToNormalized,
  trufflehogDedupeValue,
  trufflehogToNormalized,
  type SemgrepFinding,
} from "./security";

describe("semgrepToNormalized", () => {
  const findings: SemgrepFinding[] = [
    { rule: "jwt-hardcoded-secret", severity: "ERROR", message: "Hardcoded JWT secret", line: 42, endLine: 45 },
    { rule: "sql-injection", severity: "ERROR", message: "SQL injection via string concat", line: 87 },
  ];

  test("converts SemgrepFinding[] to NormalizedFinding[]", () => {
    const result = semgrepToNormalized(findings, "src/auth.ts");
    expect(result).toHaveLength(2);
    expect(result[0]?.scanner).toBe("semgrep");
    expect(result[0]?.ruleId).toBe("semgrep/jwt-hardcoded-secret");
    expect(result[0]?.message).toBe("Hardcoded JWT secret");
    expect(result[0]?.severity).toBe("high");
    expect(result[0]?.location?.file).toBe("src/auth.ts");
    expect(result[0]?.location?.startLine).toBe(42);
    expect(result[0]?.location?.endLine).toBe(45);
  });

  test("computes stable fingerprint", () => {
    const a = semgrepToNormalized(findings, "src/auth.ts");
    const b = semgrepToNormalized(findings, "src/auth.ts");
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(a[0]?.fingerprint).toHaveLength(12);
  });

  test("different inputs produce different fingerprints", () => {
    const a = semgrepToNormalized(findings, "src/auth.ts");
    const b = semgrepToNormalized(findings, "src/other.ts");
    expect(a[0]?.fingerprint).not.toBe(b[0]?.fingerprint);
  });

  test("handles empty findings array", () => {
    expect(semgrepToNormalized([], "src/auth.ts")).toEqual([]);
  });

  test("maps severity correctly", () => {
    const mixed: SemgrepFinding[] = [
      { rule: "r1", severity: "ERROR", message: "", line: 1 },
      { rule: "r2", severity: "WARNING", message: "", line: 2 },
      { rule: "r3", severity: "INFO", message: "", line: 3 },
    ];
    const result = semgrepToNormalized(mixed, "f.ts");
    expect(result[0]?.severity).toBe("high");
    expect(result[1]?.severity).toBe("medium");
    expect(result[2]?.severity).toBe("low");
  });
});

describe("trivyToNormalized", () => {
  const trivyJson = JSON.stringify({
    Results: [{
      Vulnerabilities: [
        { VulnerabilityID: "CVE-2021-23337", Severity: "CRITICAL", Title: "Lodash command injection", PkgName: "lodash" },
        { VulnerabilityID: "CVE-2020-28469", Severity: "HIGH", Title: "ReDoS in glob-parent", PkgName: "glob-parent" },
      ],
    }],
  });

  test("converts Trivy JSON to NormalizedFinding[]", () => {
    const result = trivyToNormalized(trivyJson, "lodash");
    expect(result).toHaveLength(2);
    expect(result[0]?.scanner).toBe("trivy");
    expect(result[0]?.ruleId).toBe("CVE-2021-23337");
    expect(result[0]?.message).toBe("Lodash command injection");
    expect(result[0]?.package).toBe("lodash");
  });

  test("maps severity correctly", () => {
    const result = trivyToNormalized(trivyJson, "lodash");
    expect(result[0]?.severity).toBe("critical");
    expect(result[1]?.severity).toBe("high");
  });

  test("computes stable fingerprint", () => {
    const a = trivyToNormalized(trivyJson, "lodash");
    const b = trivyToNormalized(trivyJson, "lodash");
    expect(a[0]?.fingerprint).toBe(b[0]?.fingerprint);
    expect(a[0]?.fingerprint).toHaveLength(12);
  });

  test("handles malformed JSON", () => {
    expect(trivyToNormalized("not json", "pkg")).toEqual([]);
  });

  test("handles empty JSON", () => {
    expect(trivyToNormalized("{}", "pkg")).toEqual([]);
  });

  test("handles empty Results array", () => {
    expect(trivyToNormalized(JSON.stringify({ Results: [] }), "pkg")).toEqual([]);
  });
});

describe("trivyToNormalized — package versions", () => {
  test("keeps the lockfile location plus package name, installed and fixed version", () => {
    const stdout = JSON.stringify({
      Results: [
        {
          Target: "bun.lock",
          Vulnerabilities: [
            { VulnerabilityID: "CVE-2025-1", Severity: "HIGH", PkgName: "next", InstalledVersion: "15.0.0", FixedVersion: "15.0.5, 16.0.1" },
            { VulnerabilityID: "CVE-2025-2", Severity: "CRITICAL", PkgName: "tar", InstalledVersion: "6.0.0" },
          ],
        },
      ],
    });
    const [a, b] = trivyToNormalized(stdout, "");
    expect(a).toMatchObject({
      location: { file: "bun.lock" },
      package: "next@15.0.0",
      packageName: "next",
      installedVersion: "15.0.0",
      fixedVersion: "15.0.5, 16.0.1",
    });
    expect(b?.fixedVersion).toBeUndefined();
    expect(b?.severity).toBe("critical");
  });
});

describe("semgrepWarnings", () => {
  test("summarises Semgrep's own errors with repo-relative paths", () => {
    const stdout = JSON.stringify({
      results: [],
      errors: [
        { type: ["PartialParsing", []], level: "warn", path: "/repo/src/a.tsx" },
        { type: ["PartialParsing", []], level: "warn", path: "/repo/src/b.ts" },
        { type: "Timeout", level: "warn", path: "/repo/src/c.ts" },
      ],
    });
    const w = semgrepWarnings(stdout, "/repo");
    expect(w).toBe("semgrep reported 3 error(s) — PartialParsing in 2 file(s): src/a.tsx, src/b.ts; Timeout in 1 file(s): src/c.ts");
  });

  test("lists at most three files per type", () => {
    const errors = ["a", "b", "c", "d", "e"].map((n) => ({ type: ["PartialParsing"], path: `/r/${n}.ts` }));
    expect(semgrepWarnings(JSON.stringify({ errors }), "/r")).toContain("a.ts, b.ts, c.ts +2 more");
  });

  test("is undefined with no errors or unparsable output", () => {
    expect(semgrepWarnings(JSON.stringify({ results: [], errors: [] }))).toBeUndefined();
    expect(semgrepWarnings("not json")).toBeUndefined();
    expect(semgrepWarnings("null")).toBeUndefined();
  });
});

describe("trufflehogToNormalized — URL credentials de-duplicate on the password", () => {
  const result = (detector: string, raw: string) =>
    JSON.stringify({
      DetectorName: detector,
      Verified: false,
      Raw: raw,
      SourceMetadata: { Data: { Filesystem: { file: "/repo/src/db.ts", line: 3 } } },
    });

  test("the URI detector's hash is the password's, which is what the built-in rule hashes", () => {
    const [finding] = trufflehogToNormalized(result("URI", "https://deploy:Zk9vQ2mLw7RnT4xB@git.internal.example.org")); // aegis:ignore
    expect(finding!.secretHash).toBe(hashSecret("Zk9vQ2mLw7RnT4xB")); // aegis:ignore
  });

  test.each([
    ["URI", "https://example.org/no-credentials"],
    ["AWS", "AKIAQYLPMN5HGBQWERTY"], // aegis:ignore
    ["Github", "https://user:pw@host"],
  ])("%s keeps hashing its whole Raw value when it is not a URI credential: %s", (detector, raw) => {
    const [finding] = trufflehogToNormalized(result(detector, raw));
    expect(finding!.secretHash).toBe(hashSecret(raw));
  });

  test("trufflehogDedupeValue only rewrites the URI detector", () => {
    expect(trufflehogDedupeValue("URI", "ftp://u:secretpw@h")).toBe("secretpw");
    expect(trufflehogDedupeValue("Github", "ftp://u:secretpw@h")).toBe("ftp://u:secretpw@h");
  });
});
