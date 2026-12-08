import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as manager from "../lib/provisioner/manager.ts";
import { scannerRunner, zizmorArgv } from "../lib/scanner.ts";
import { fixGuidance } from "../report/fix-guide.ts";
import { zizmorFoundNoInputs, zizmorToNormalized, zizmorWarnings } from "./external-scanners.ts";
import { scanDirectory, type ToolLocator } from "./orchestrator.ts";

/** Quoted workflow text zizmor puts in `concrete.feature`; must never reach a finding. */
const FEATURE_TEXT = "password: not-a-real-registry-password"; // aegis:ignore

function location(path: string, kind: string, annotation: string, row: number, column: number, endRow = row, endColumn = column + 10) {
  return {
    symbolic: { key: { Local: { verbatim_path: path } }, annotation, route: { route: [] }, feature_kind: "Normal", kind },
    concrete: {
      location: { start_point: { row, column }, end_point: { row: endRow, column: endColumn }, offset_span: { start: 0, end: 1 } },
      feature: FEATURE_TEXT,
      comments: [],
    },
  };
}

/** Shape of `zizmor 1.33.1 --format json-v1`, trimmed from a real run. */
function zizmorOutput(path: string): string {
  return JSON.stringify([
    {
      ident: "template-injection",
      desc: "code injection via template expansion",
      url: "https://docs.zizmor.sh/audits/#template-injection",
      determinations: { confidence: "High", severity: "High", persona: "Regular" },
      locations: [
        location(path, "Hidden", "this step", 10, 8),
        location(path, "Primary", "may expand into attacker-controllable code", 10, 23),
        location(path, "Related", "this run block", 10, 8),
      ],
      ignored: false,
      fixes: [{ title: "replace expression with environment variable", key: { Local: { verbatim_path: path } }, disposition: "unsafe" }],
    },
    {
      ident: "excessive-permissions",
      desc: "overly broad permissions",
      url: "https://docs.zizmor.sh/audits/#excessive-permissions",
      determinations: { confidence: "Medium", severity: "Medium", persona: "Regular" },
      locations: [
        location(path, "Related", "this job", 4, 2),
        location(path, "Primary", "default permissions used due to no permissions: block", 4, 2, 12, 0),
      ],
      ignored: false,
      fixes: [],
    },
    {
      ident: "unpinned-uses",
      desc: "unpinned action reference",
      url: "https://docs.zizmor.sh/audits/#unpinned-uses",
      determinations: { confidence: "High", severity: "High", persona: "Regular" },
      locations: [location(path, "Primary", "action is not pinned to a hash", 7, 14)],
      ignored: true,
      fixes: [],
    },
  ]);
}

describe("zizmorToNormalized", () => {
  const findings = zizmorToNormalized(zizmorOutput("/repo/.github/workflows/ci.yml"), "/repo");

  test("maps each finding to its primary location, 1-based, repo-relative", () => {
    const injection = findings.find((f) => f.ruleId === "zizmor/template-injection")!;
    expect(injection.scanner).toBe("zizmor");
    expect(injection.severity).toBe("high");
    expect(injection.location).toEqual({ file: ".github/workflows/ci.yml", startLine: 11 });
    expect(injection.message).toBe("code injection via template expansion: may expand into attacker-controllable code (confidence: high)");
    expect(injection.cwe).toEqual(["CWE-94"]);
  });

  test("a span that ends at column 0 does not include that line", () => {
    const perms = findings.find((f) => f.ruleId === "zizmor/excessive-permissions")!;
    expect(perms.location).toEqual({ file: ".github/workflows/ci.yml", startLine: 5, endLine: 12 });
    expect(perms.severity).toBe("medium");
    expect(perms.cwe).toEqual(["CWE-250"]);
  });

  test("findings zizmor marks ignored are dropped", () => {
    expect(findings.some((f) => f.ruleId === "zizmor/unpinned-uses")).toBe(false);
    expect(findings).toHaveLength(2);
  });

  test("the fix names zizmor's suggested fix and the audit docs", () => {
    const injection = findings.find((f) => f.ruleId === "zizmor/template-injection")!;
    expect(injection.fix).toBe("Replace expression with environment variable. See https://docs.zizmor.sh/audits/#template-injection");
    expect(fixGuidance(findings.find((f) => f.ruleId === "zizmor/excessive-permissions")!)).toBe(
      "See https://docs.zizmor.sh/audits/#excessive-permissions",
    );
  });

  test("never copies the quoted workflow text", () => {
    expect(JSON.stringify(findings)).not.toContain(FEATURE_TEXT);
  });

  test("fingerprints use the repo-relative path", () => {
    const elsewhere = zizmorToNormalized(zizmorOutput("/other/checkout/.github/workflows/ci.yml"), "/other/checkout");
    expect(elsewhere.map((f) => f.fingerprint)).toEqual(findings.map((f) => f.fingerprint));
  });

  test("maps zizmor severities onto the Aegis scale", () => {
    const one = (severity: string) =>
      zizmorToNormalized(JSON.stringify([{ ident: "x", determinations: { severity } }]))[0]!.severity;
    expect(one("High")).toBe("high");
    expect(one("Medium")).toBe("medium");
    expect(one("Low")).toBe("low");
    expect(one("Informational")).toBe("info");
    expect(one("Unknown")).toBe("low");
  });

  test("tolerates bad JSON and missing fields", () => {
    expect(zizmorToNormalized("not json")).toEqual([]);
    expect(zizmorToNormalized("null")).toEqual([]);
    expect(zizmorToNormalized('{"a":1}')).toEqual([]);
    const [bare] = zizmorToNormalized(JSON.stringify([{}, null]));
    expect(bare!.ruleId).toBe("zizmor/unknown");
    expect(bare!.location).toBeUndefined();
    expect(bare!.cwe).toBeUndefined();
  });

  test("an audit URL that is not https is not copied into the fix", () => {
    const [f] = zizmorToNormalized(JSON.stringify([{ ident: "x", url: "javascript:alert(1)" }]));
    expect(f!.fix).toBeUndefined();
  });
});

describe("zizmor argv and exit handling", () => {
  test("runs offline, as JSON, without severity exit codes or informational findings", () => {
    const argv = zizmorArgv("/bin/zizmor", "/repo", true);
    expect(argv[0]).toBe("/bin/zizmor");
    expect(argv.at(-1)).toBe("/repo");
    expect(argv.join(" ")).toContain("--format json-v1");
    expect(argv.join(" ")).toContain("--min-severity low");
    for (const flag of ["--offline", "--no-exit-codes", "--no-progress"]) expect(argv).toContain(flag);
    for (const flag of ["--no-config", "--no-ignores", "--collect=all"]) expect(argv).not.toContain(flag);
  });

  test("an untrusted target cannot use its own zizmor config, ignore comments or .gitignore", () => {
    const argv = zizmorArgv("zizmor", "/repo");
    for (const flag of ["--no-config", "--no-ignores", "--collect=all"]) expect(argv).toContain(flag);
  });

  test("exit 3 'no inputs collected' is nothing to scan; other failures are not", () => {
    expect(zizmorFoundNoInputs(3, "fatal: no audit was performed\nerror: no inputs collected\n")).toBe(true);
    expect(zizmorFoundNoInputs(1, "error: no inputs collected")).toBe(false);
    expect(zizmorFoundNoInputs(3, "error: something else")).toBe(false);
  });

  test("files zizmor could not parse become a warning", () => {
    expect(zizmorWarnings("")).toBeUndefined();
    expect(zizmorWarnings(" WARN zizmor::registry::input: failed to parse input: x\n WARN ...: failed to parse input: y\n")).toContain("2 workflow/action file(s)");
  });
});

describe("scanDirectory with zizmor", () => {
  const onlyZizmor: ToolLocator = (tool) => (tool === "zizmor" ? "/fake/zizmor" : null);
  const dirs: string[] = [];
  afterEach(async () => {
    while (dirs.length > 0) await rm(dirs.pop()!, { recursive: true, force: true });
  });
  async function tempRepo(): Promise<string> {
    const dir = await mkdtemp(join(tmpdir(), "aegis-zizmor-"));
    dirs.push(dir);
    return dir;
  }

  function stubRun(result: { exitCode: number; stdout: string; stderr: string }) {
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok", degraded: false, durationMs: 3, ...result,
    });
    return { run, restore: () => { run.mockRestore(); ensure.mockRestore(); } };
  }

  test("findings land in the report, repo-relative, with the --timeout budget and the trust flags", async () => {
    const dir = await tempRepo();
    const { run, restore } = stubRun({ exitCode: 0, stdout: zizmorOutput(join(dir, ".github/workflows/ci.yml")), stderr: "" });
    try {
      const report = await scanDirectory(dir, { locate: onlyZizmor, timeoutMs: 9_000 });
      const [argv, budget] = run.mock.calls[0] as [string[], number];
      expect(argv).toContain("--no-config");
      expect(budget).toBe(9_000);
      const run0 = report.scanners.find((s) => s.name === "zizmor")!;
      expect(run0.status).toBe("ok");
      expect(run0.detail).toContain("not honoured");
      const injection = report.findings.find((f) => f.ruleId === "zizmor/template-injection")!;
      expect(injection.location?.file).toBe(".github/workflows/ci.yml");
      expect(JSON.stringify(report)).not.toContain(FEATURE_TEXT);
    } finally {
      restore();
    }
  });

  test("a trusted target keeps its zizmor config and ignore comments", async () => {
    const dir = await tempRepo();
    const { run, restore } = stubRun({ exitCode: 0, stdout: "[]", stderr: "" });
    try {
      await scanDirectory(dir, { locate: onlyZizmor, trustTargetConfig: true });
      const [argv] = run.mock.calls[0] as [string[], number];
      expect(argv).not.toContain("--no-config");
      expect(argv).not.toContain("--no-ignores");
    } finally {
      restore();
    }
  });

  test("a repo with no workflows is a nothing-to-scan run, not ok and not degraded", async () => {
    const dir = await tempRepo();
    const { restore } = stubRun({ exitCode: 3, stdout: "", stderr: "fatal: no audit was performed\nerror: no inputs collected\n" });
    try {
      const report = await scanDirectory(dir, { locate: onlyZizmor });
      const z = report.scanners.find((s) => s.name === "zizmor")!;
      expect(z.status).toBe("nothing-to-scan");
      expect(z.detail).toContain("no GitHub Actions workflows");
      expect(report.coverage!.toolsRun).not.toContain("zizmor");
      expect(report.coverage!.toolsNothingToScan!.map((t) => t.name)).toContain("zizmor");
      expect(z.error).toBeUndefined();
      expect(report.degraded).toEqual([]);
    } finally {
      restore();
    }
  });

  test("workflows that only failed to parse are reported as a warning", async () => {
    const dir = await tempRepo();
    const { restore } = stubRun({
      exitCode: 3,
      stdout: "",
      stderr: " WARN zizmor::registry::input: failed to parse input: bad key\nerror: no inputs collected\n",
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyZizmor });
      const z = report.scanners.find((s) => s.name === "zizmor")!;
      expect(z.status).toBe("nothing-to-scan");
      expect(z.warning).toContain("1 workflow/action file(s) could not be parsed");
    } finally {
      restore();
    }
  });

  test("any other failure is degraded with zizmor's stderr", async () => {
    const dir = await tempRepo();
    const { restore } = stubRun({ exitCode: 1, stdout: "", stderr: "error: boom\n" });
    try {
      const report = await scanDirectory(dir, { locate: onlyZizmor });
      const z = report.scanners.find((s) => s.name === "zizmor")!;
      expect(z.status).toBe("error");
      expect(z.error).toBe("exit 1: error: boom");
      expect(report.degraded).toEqual(["zizmor"]);
    } finally {
      restore();
    }
  });

  test("zizmor missing is skipped with the aegis tools install hint", async () => {
    const dir = await tempRepo();
    const report = await scanDirectory(dir, { locate: () => null });
    const z = report.scanners.find((s) => s.name === "zizmor")!;
    expect(z.status).toBe("skipped");
    expect(z.installHint).toBe("aegis tools install zizmor");
  });
});
