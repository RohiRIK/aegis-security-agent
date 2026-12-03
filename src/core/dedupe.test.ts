import { describe, expect, test } from "bun:test";

import { dedupeFindings, fromAegisFinding, isSameFinding, relativizeFinding, toAegisFinding, toRelativePath } from "./dedupe.ts";
import type { NormalizedFinding } from "./findings.ts";

function f(partial: Partial<NormalizedFinding> & Pick<NormalizedFinding, "scanner" | "ruleId">): NormalizedFinding {
  return { message: partial.ruleId, severity: "high", ...partial };
}

describe("relativizeFinding", () => {
  test("makes absolute paths under the root relative, POSIX style", () => {
    const out = relativizeFinding(f({ scanner: "semgrep", ruleId: "r", location: { file: "/repo/app/x.js", startLine: 3 } }), "/repo");
    expect(out.location).toEqual({ file: "app/x.js", startLine: 3 });
  });

  test("leaves relative paths and paths outside the root alone", () => {
    expect(relativizeFinding(f({ scanner: "trivy", ruleId: "r", location: { file: "package-lock.json" } }), "/repo").location?.file).toBe("package-lock.json");
    expect(relativizeFinding(f({ scanner: "semgrep", ruleId: "r", location: { file: "/elsewhere/a.js" } }), "/repo").location?.file).toBe("/elsewhere/a.js");
    expect(relativizeFinding(f({ scanner: "semgrep", ruleId: "r", location: { file: "./a.js" } }), "/repo").location?.file).toBe("a.js");
  });
});

describe("isSameFinding", () => {
  const base = { location: { file: "a.js", startLine: 10 } };

  test("same file, line within ±2, shared CWE", () => {
    expect(isSameFinding(
      f({ scanner: "semgrep", ruleId: "x", cwe: ["CWE-89"], ...base }),
      f({ scanner: "njsscan", ruleId: "y", cwe: ["CWE-89", "CWE-20"], location: { file: "a.js", startLine: 12 } }),
    )).toBe(true);
  });

  test("line 3 away is a different finding", () => {
    expect(isSameFinding(
      f({ scanner: "semgrep", ruleId: "x", cwe: ["CWE-89"], ...base }),
      f({ scanner: "njsscan", ruleId: "x", cwe: ["CWE-89"], location: { file: "a.js", startLine: 13 } }),
    )).toBe(false);
  });

  test("different file is a different finding", () => {
    expect(isSameFinding(
      f({ scanner: "semgrep", ruleId: "x", ...base }),
      f({ scanner: "njsscan", ruleId: "x", location: { file: "b.js", startLine: 10 } }),
    )).toBe(false);
  });

  test("disjoint CWE sets do not match even with the same rule id", () => {
    expect(isSameFinding(
      f({ scanner: "semgrep", ruleId: "x", cwe: ["CWE-79"], ...base }),
      f({ scanner: "njsscan", ruleId: "x", cwe: ["CWE-89"], ...base }),
    )).toBe(false);
  });

  test("without CWE on both sides, the rule id decides", () => {
    expect(isSameFinding(f({ scanner: "semgrep", ruleId: "x", ...base }), f({ scanner: "njsscan", ruleId: "x", ...base }))).toBe(true);
    expect(isSameFinding(f({ scanner: "semgrep", ruleId: "x", cwe: ["CWE-1"], ...base }), f({ scanner: "njsscan", ruleId: "y", ...base }))).toBe(false);
  });

  test("secret hashes decide when both sides carry one", () => {
    const a = f({ scanner: "trufflehog", ruleId: "t", cwe: ["CWE-798"], secretHash: "h1", ...base });
    expect(isSameFinding(a, f({ scanner: "gitleaks", ruleId: "g", cwe: ["CWE-798"], secretHash: "h1", ...base }))).toBe(true);
    expect(isSameFinding(a, f({ scanner: "gitleaks", ruleId: "g", cwe: ["CWE-798"], secretHash: "h2", ...base }))).toBe(false);
  });

  test("a line on one side only is not a match", () => {
    expect(isSameFinding(
      f({ scanner: "semgrep", ruleId: "x", ...base }),
      f({ scanner: "njsscan", ruleId: "x", location: { file: "a.js" } }),
    )).toBe(false);
  });

  test("dependency findings match on rule and package", () => {
    const vuln = { location: { file: "package-lock.json" }, package: "lodash@4.17.20" };
    expect(isSameFinding(f({ scanner: "trivy", ruleId: "CVE-1", ...vuln }), f({ scanner: "njsscan", ruleId: "CVE-1", ...vuln }))).toBe(true);
    expect(isSameFinding(
      f({ scanner: "trivy", ruleId: "CVE-1", ...vuln }),
      f({ scanner: "njsscan", ruleId: "CVE-1", location: { file: "package-lock.json" }, package: "other@1" }),
    )).toBe(false);
  });
});

describe("dedupeFindings", () => {
  test("merges cross-tool duplicates: worst severity is primary, tools/CWE/OWASP unioned", () => {
    const out = dedupeFindings([
      f({ scanner: "gitleaks-replacement", ruleId: "rsa-key", severity: "critical", cwe: ["CWE-798"], location: { file: "k.pem", startLine: 1 } }),
      f({ scanner: "trufflehog", ruleId: "trufflehog/PrivateKey", severity: "high", cwe: ["CWE-798"], secretHash: "h", fix: "rotate", location: { file: "k.pem", startLine: 1 } }),
      f({ scanner: "semgrep", ruleId: "semgrep/private-key", severity: "high", cwe: ["CWE-798", "CWE-321"], owasp: ["A07:2021"], location: { file: "k.pem", startLine: 2 } }),
    ]);
    expect(out).toHaveLength(1);
    expect(out[0]!.scanner).toBe("gitleaks-replacement");
    expect(out[0]!.severity).toBe("critical");
    expect(out[0]!.tools).toEqual(["gitleaks-replacement", "semgrep", "trufflehog"]);
    expect(out[0]!.cwe).toEqual(["CWE-798", "CWE-321"]);
    expect(out[0]!.owasp).toEqual(["A07:2021"]);
    expect(out[0]!.fix).toBe("rotate");
  });

  test("never merges two findings from the same tool", () => {
    const out = dedupeFindings([
      f({ scanner: "weak-crypto", ruleId: "md5", location: { file: "a.js", startLine: 1 } }),
      f({ scanner: "weak-crypto", ruleId: "md5", location: { file: "a.js", startLine: 2 } }),
    ]);
    expect(out).toHaveLength(2);
  });

  test("drops an exact repeat from the same tool", () => {
    const one = f({ scanner: "semgrep", ruleId: "x", fingerprint: "fp", location: { file: "a.js", startLine: 1 } });
    expect(dedupeFindings([one, { ...one }])).toHaveLength(1);
  });

  test("is independent of input order", () => {
    const items = [
      f({ scanner: "semgrep", ruleId: "x", severity: "medium", cwe: ["CWE-89"], location: { file: "a.js", startLine: 4 } }),
      f({ scanner: "njsscan", ruleId: "y", severity: "high", cwe: ["CWE-89"], location: { file: "a.js", startLine: 5 } }),
      f({ scanner: "trivy", ruleId: "CVE-1", location: { file: "package-lock.json" }, package: "p@1" }),
    ];
    const forward = dedupeFindings(items);
    const backward = dedupeFindings([...items].reverse());
    expect(forward).toEqual(backward);
    expect(forward).toHaveLength(2);
    expect(forward.find((x) => x.cwe?.includes("CWE-89"))?.scanner).toBe("njsscan");
  });

  test("single findings get tools = [scanner]", () => {
    expect(dedupeFindings([f({ scanner: "semgrep", ruleId: "x" })])[0]!.tools).toEqual(["semgrep"]);
  });
});

describe("aegis/v2 conversion", () => {
  test("round-trips and drops the secret hash", () => {
    const finding = f({
      scanner: "trufflehog",
      ruleId: "trufflehog/AWS",
      cwe: ["CWE-798"],
      tools: ["trufflehog"],
      fingerprint: "abc",
      secretHash: "s3cr3th4sh",
      location: { file: "a.env", startLine: 2 },
    });
    const v2 = toAegisFinding(finding);
    expect(v2).toEqual({
      tool: "trufflehog",
      ruleId: "trufflehog/AWS",
      title: "trufflehog/AWS",
      severity: "high",
      file: "a.env",
      line: 2,
      cwe: ["CWE-798"],
      owasp: [],
      fingerprint: "abc",
      tools: ["trufflehog"],
    });
    expect(JSON.stringify(v2)).not.toContain("s3cr3th4sh");
    const back = fromAegisFinding(v2);
    expect(back.scanner).toBe("trufflehog");
    expect(back.location).toEqual({ file: "a.env", startLine: 2 });
    expect(back.secretHash).toBeUndefined();
  });

  test("fills a fingerprint when the scanner gave none", () => {
    expect(toAegisFinding(f({ scanner: "semgrep", ruleId: "x" })).fingerprint).toMatch(/^[0-9a-f]{12}$/);
  });
});

describe("toRelativePath / relativizeFinding — consistent repo-relative paths", () => {
  test.each([
    ["/repo/src/a.ts", "src/a.ts"],
    ["./src/a.ts", "src/a.ts"],
    ["src/./lib/../a.ts", "src/a.ts"],
    ["src/a.ts", "src/a.ts"],
    ["/elsewhere/a.ts", "/elsewhere/a.ts"],
    ["/repository/a.ts", "/repository/a.ts"],
    ["/repo", "."],
    ["/repo/", "."],
    ["/repo/..hidden/a.ts", "..hidden/a.ts"],
    ["src/../../etc/passwd", "/etc/passwd"],
    ["../etc/passwd", "/etc/passwd"],
    ["/repo/src/../../etc/passwd", "/etc/passwd"],
    ["/repo/src/../lib/a.ts", "lib/a.ts"],
    ["/elsewhere/./x/../a.ts", "/elsewhere/a.ts"],
  ])("%s → %s", (input, expected) => {
    expect(toRelativePath(input, "/repo")).toBe(expected);
  });

  test("the scan root itself is '.', not the absolute path", () => {
    expect(toRelativePath("/repo", "/repo")).toBe(".");
    expect(toRelativePath("/tmp/scan", "/tmp/scan")).toBe(".");
  });

  test("a '..hidden' directory name is not treated as an escape", () => {
    expect(toRelativePath("/repo/..hidden/key.pem", "/repo")).toBe("..hidden/key.pem");
    expect(toRelativePath("..hidden/key.pem", "/repo")).toBe("..hidden/key.pem");
  });

  test("a relative path that would walk out of the root is emitted as an absolute path, never as '../…'", () => {
    expect(toRelativePath("src/../../etc/passwd", "/repo")).toBe("/etc/passwd");
    expect(toRelativePath("../etc/passwd", "/repo")).not.toMatch(/^\.\./);
    expect(toRelativePath("/etc/passwd", "/repo")).toBe("/etc/passwd");
  });

  test("a tool that echoes the root's realpath still gets a repo-relative path", () => {
    expect(toRelativePath("/private/tmp/scan/src/a.ts", "/tmp/scan", "/private/tmp/scan")).toBe("src/a.ts");
    const out = relativizeFinding(
      f({ scanner: "trufflehog", ruleId: "r", location: { file: "/private/tmp/scan/k.pem", startLine: 1 } }),
      "/tmp/scan",
      "/private/tmp/scan",
    );
    expect(out.location?.file).toBe("k.pem");
  });
});

describe("toAegisFinding / fromAegisFinding — new fields round-trip", () => {
  test("package versions and path context survive report.json", () => {
    const original = f({
      scanner: "trivy",
      ruleId: "CVE-1",
      severity: "low",
      location: { file: "tests/fixtures/bun.lock" },
      package: "lodash@4.17.20",
      packageName: "lodash",
      installedVersion: "4.17.20",
      fixedVersion: "4.17.21",
      context: "test",
      originalSeverity: "critical",
      fingerprint: "abc",
      tools: ["trivy"],
    });
    const back = fromAegisFinding(toAegisFinding(original));
    expect(back).toMatchObject({
      packageName: "lodash",
      installedVersion: "4.17.20",
      fixedVersion: "4.17.21",
      context: "test",
      originalSeverity: "critical",
      severity: "low",
    });
  });
});
