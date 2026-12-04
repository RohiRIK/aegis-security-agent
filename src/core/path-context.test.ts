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
    "bench/safety-dev.json",
    "benchmarks/run.ts",
    "packages/api/bench/load.ts",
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
    "src/benchmark.ts",
    "src/benched/a.ts",
    "requirements.txt",
    "docs/build.sh",
    undefined,
  ])("%s is ordinary source", (file) => {
    expect(pathContext(file)).toBeUndefined();
  });
});

describe("pathContext — prose documents", () => {
  test.each(["README.md", "docs/HANDOFF.md", "CHANGELOG.md", "AGENTS.md", "guide.mdx", "docs/index.rst", "notes.adoc"])(
    "%s is a docs path",
    (file) => {
      expect(pathContext(file)).toBe("docs");
    },
  );

  test("tests and examples win over docs (docs/examples/x.md is an example)", () => {
    expect(pathContext("docs/examples/usage.md")).toBe("example");
    expect(pathContext("tests/fixtures/readme.md")).toBe("test");
  });
});

describe("applyPathContext — docs", () => {
  const docFinding = (over: Partial<NormalizedFinding>): NormalizedFinding => ({
    scanner: "custom-patterns",
    ruleId: "custom-patterns/shell-recursive-force-remove-root",
    message: "rm -rf against a root-anchored or unquoted path",
    severity: "high",
    location: { file: "docs/PROVIDERS.md", startLine: 53 },
    ...over,
  });

  test("a command quoted in a document is kept, marked docs and capped at low", () => {
    const out = applyPathContext(docFinding({}));
    expect(out).toMatchObject({ severity: "low", context: "docs", originalSeverity: "high" });
    expect(contextNote(out)).toBe("docs path; was high");
  });

  test("a secret in a document keeps its severity and gets no docs mark", () => {
    const hashed = docFinding({ scanner: "gitleaks-replacement", ruleId: "gitleaks-replacement/github-token", severity: "critical", secretHash: "abc" });
    expect(applyPathContext(hashed)).toBe(hashed);
    const tagged = docFinding({ scanner: "trufflehog", ruleId: "trufflehog/URI", severity: "high", cwe: ["CWE-798"] });
    expect(applyPathContext(tagged)).toBe(tagged);
  });

  test("a built-in private-key hit (no hash, no CWE) in a document is a secret too", () => {
    const key = docFinding({ scanner: "gitleaks-replacement", ruleId: "gitleaks-replacement/private-key-block", severity: "critical" });
    expect(key.cwe).toBeUndefined();
    expect(key.secretHash).toBeUndefined();
    expect(applyPathContext(key)).toBe(key);
  });

  test("a secret in a test file is still capped (only docs is exempt)", () => {
    const out = applyPathContext(docFinding({ severity: "critical", cwe: ["CWE-798"], location: { file: "tests/a.test.ts", startLine: 1 } }));
    expect(out).toMatchObject({ severity: "low", context: "test" });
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
