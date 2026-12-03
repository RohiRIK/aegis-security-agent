import { describe, expect, test } from "bun:test";

import type { NormalizedFinding } from "./findings.ts";
import { applyPathContext, contextNote, pathContext } from "./path-context.ts";
import { TEST_OR_EXAMPLE_PATH } from "./patterns.ts";

const finding = (file: string, severity: NormalizedFinding["severity"] = "critical"): NormalizedFinding => ({
  scanner: "gitleaks-replacement",
  ruleId: "gitleaks-replacement/github-token",
  message: "GitHub personal access / OAuth token",
  severity,
  location: { file, startLine: 3 },
});

describe("pathContext", () => {
  test.each([
    "tests/cert.test.ts",
    "src/__tests__/mask.ts",
    "e2e/login.spec.ts",
    "scripts/qa/redaction.sh",
    "python/test_egress_scrub.py",
    "pkg/scrub_test.go",
    "fixtures/keys.json",
    "test/fixture/a.pem",
    "src/__snapshots__/x.snap",
    "spec/models/user_spec.rb",
    "conftest.py",
    "testdata/sample.txt",
  ])("%s is a test path", (file) => {
    expect(pathContext(file)).toBe("test");
    expect(TEST_OR_EXAMPLE_PATH.test(file)).toBe(true);
  });

  test.each(["docs/examples/pre-commit.yaml", "examples/basic/index.ts", "samples/app.py", ".env.example", "config/app.sample.json"])(
    "%s is an example path",
    (file) => {
      expect(pathContext(file)).toBe("example");
      expect(TEST_OR_EXAMPLE_PATH.test(file)).toBe(true);
    },
  );

  test.each([
    "src/services/graph/cert.ts",
    "src/latest.ts",
    "contest.py",
    "src/attestation/verify.ts",
    "scripts/qa-report.ts",
    "src/testing-library-shim.ts",
    "src/testing_utils.ts",
    "contest/",
    "contest/solve.py",
    "latest/",
    "latest/index.ts",
    "docs/README.md",
    undefined,
  ])("%s is ordinary source", (file) => {
    expect(pathContext(file)).toBeUndefined();
  });
});

describe("applyPathContext", () => {
  test("keeps a test-path finding, marks it, and caps it at low with the original severity", () => {
    const out = applyPathContext(finding("tests/a.test.ts", "critical"));
    expect(out.severity).toBe("low");
    expect(out.context).toBe("test");
    expect(out.originalSeverity).toBe("critical");
    expect(out.ruleId).toBe("gitleaks-replacement/github-token");
  });

  test("a low or info finding is marked but not changed, and records no originalSeverity", () => {
    expect(applyPathContext(finding("examples/a.ts", "low"))).toMatchObject({ severity: "low", context: "example" });
    expect(applyPathContext(finding("examples/a.ts", "info")).originalSeverity).toBeUndefined();
  });

  test("ordinary paths and findings without a file are returned unchanged", () => {
    const plain = finding("src/a.ts");
    expect(applyPathContext(plain)).toBe(plain);
    const noFile: NormalizedFinding = { scanner: "trivy", ruleId: "CVE-1", message: "x", severity: "high" };
    expect(applyPathContext(noFile)).toBe(noFile);
  });

  test("is idempotent", () => {
    const once = applyPathContext(finding("tests/a.ts", "high"));
    expect(applyPathContext(once)).toEqual(once);
  });

  test("contextNote describes the mark", () => {
    expect(contextNote(applyPathContext(finding("tests/a.ts", "high")))).toBe("test path; was high");
    expect(contextNote(applyPathContext(finding("examples/a.ts", "low")))).toBe("example path");
    expect(contextNote(finding("src/a.ts"))).toBeUndefined();
  });
});
