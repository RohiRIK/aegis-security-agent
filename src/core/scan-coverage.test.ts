import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as manager from "../lib/provisioner/manager.ts";
import { scannerRunner } from "../lib/scanner.ts";
import { emptySelection } from "./rules-config.ts";
import { scanDirectory, type ToolLocator } from "./orchestrator.ts";
import { buildReportDocument, buildSummary, parseReportDocument } from "../report/document.ts";
import { coverageRows } from "../report/coverage.ts";
import { trivyFoundNoTargets } from "../report/npm-evidence.ts";

const dirs: string[] = [];
afterEach(async () => {
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
});
async function tempRepo(files: Record<string, string> = { "a.txt": "hello\n" }): Promise<string> {
  const dir = await realpath(await mkdtemp(join(tmpdir(), "aegis-cov-")));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) await writeFile(join(dir, name), body);
  return dir;
}
const onlyTrivy: ToolLocator = (tool) => (tool === "trivy" ? "/fake/trivy" : null);

function stubTrivy(stdout: string) {
  const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
  const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({ status: "ok", exitCode: 0, stdout, stderr: "", degraded: false, durationMs: 2 });
  return () => { run.mockRestore(); ensure.mockRestore(); };
}

describe("Trivy with nothing to scan (item 7)", () => {
  test("no Results means nothing-to-scan, with a note, and it is not counted as a tool that ran", async () => {
    const dir = await tempRepo();
    const restore = stubTrivy(JSON.stringify({ SchemaVersion: 2, ArtifactName: ".", ArtifactType: "filesystem" }));
    try {
      const report = await scanDirectory(dir, { locate: onlyTrivy });
      const trivy = report.scanners.find((s) => s.name === "trivy")!;
      expect(trivy.status).toBe("nothing-to-scan");
      expect(trivy.detail).toContain("no dependency lockfile");
      expect(report.degraded).toEqual([]);
      expect(report.coverage!.toolsRun).not.toContain("trivy");
      expect(report.coverage!.toolsNothingToScan).toEqual([{ name: "trivy", reason: trivy.detail! }]);
      const summary = buildSummary(buildReportDocument(report, "1.0.0"));
      expect(summary.nothingToScan).toEqual(["trivy"]);
    } finally { restore(); }
  });

  test("a zizmor run with no inputs is nothing-to-scan too", async () => {
    const dir = await tempRepo();
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({ status: "ok", exitCode: 3, stdout: "[]", stderr: "error: no inputs collected\n", degraded: false, durationMs: 1 });
    try {
      const report = await scanDirectory(dir, { locate: (tool) => (tool === "zizmor" ? "/fake/zizmor" : null) });
      expect(report.scanners.find((s) => s.name === "zizmor")!.status).toBe("nothing-to-scan");
    } finally { run.mockRestore(); ensure.mockRestore(); }
  });

  test("a listed target, even a clean one, stays ok", async () => {
    const dir = await tempRepo();
    const restore = stubTrivy(JSON.stringify({ SchemaVersion: 2, Results: [{ Target: "Dockerfile", Class: "config", MisconfSummary: { Successes: 3, Failures: 0 } }] }));
    try {
      const report = await scanDirectory(dir, { locate: onlyTrivy });
      expect(report.scanners.find((s) => s.name === "trivy")!.status).toBe("ok");
      expect(report.coverage!.toolsRun).toContain("trivy");
    } finally { restore(); }
  });

  test("trivyFoundNoTargets: missing, null and empty Results; never on bad JSON", () => {
    expect(trivyFoundNoTargets("{}")).toBe(true);
    expect(trivyFoundNoTargets('{"Results":null}')).toBe(true);
    expect(trivyFoundNoTargets('{"Results":[]}')).toBe(true);
    expect(trivyFoundNoTargets('{"Results":[{"Target":"package-lock.json"}]}')).toBe(false);
    expect(trivyFoundNoTargets("not json")).toBe(false);
  });
});

describe("accurate skip reasons and recorded configuration (item 8)", () => {
  const nothing: ToolLocator = () => null;

  test("--scanners and --scanner-disable each name themselves; the selection and target-config use are recorded", async () => {
    const dir = await tempRepo();
    const report = await scanDirectory(dir, {
      locate: nothing,
      selection: { ...emptySelection(), only: ["weak-crypto", "hardcoded-ip"], disabled: ["hardcoded-ip"] },
      trustTargetConfig: false,
      targetConfigIgnoredBy: "flag",
    });
    const byName = Object.fromEntries(report.scanners.map((s) => [s.name, s]));
    expect(byName.semgrep!.detail).toBe("not selected: --scanners lists only weak-crypto, hardcoded-ip");
    expect(byName["hardcoded-ip"]!.detail).toBe("disabled by --scanner-disable");
    expect(JSON.stringify(report.scanners)).not.toContain("aegis-rules.json");
    expect(report.coverage!.targetConfig).toBe("ignored-flag");
    expect(report.coverage!.scannerSelection).toEqual({ only: ["weak-crypto", "hardcoded-ip"], disabled: ["hardcoded-ip"], enableAll: false });
    const rows = Object.fromEntries(coverageRows(report).map((r) => [r.label, r.value]));
    expect(rows["Target configuration"]).toContain("--ignore-target-config");
    expect(rows["Scanner selection"]).toBe("--scanners weak-crypto,hardcoded-ip --scanner-disable hardcoded-ip");
    expect(rows["Tools run"]).toBe("weak-crypto");
  });

  test("only an honoured aegis-rules.json is blamed", async () => {
    const dir = await tempRepo({ "aegis-rules.json": JSON.stringify({ scanners: { "weak-crypto": { enabled: false } } }) });
    const trusted = await scanDirectory(dir, { locate: nothing, trustTargetConfig: true });
    expect(trusted.scanners.find((s) => s.name === "weak-crypto")!.detail).toBe("disabled by the target's aegis-rules.json");
    expect(trusted.coverage!.targetConfig).toBe("honoured");
    expect(trusted.coverage!.scannerSelection).toBeUndefined();
    const remote = await scanDirectory(dir, { locate: nothing, trustTargetConfig: false, targetConfigIgnoredBy: "remote" });
    expect(remote.scanners.find((s) => s.name === "weak-crypto")!.status).toBe("ok");
    expect(remote.coverage!.targetConfig).toBe("ignored-remote");
  });

  test("the new coverage fields survive report.json and reject junk", async () => {
    const dir = await tempRepo();
    const report = await scanDirectory(dir, { locate: nothing, targetConfigIgnoredBy: "flag", selection: { ...emptySelection(), only: ["weak-crypto"] } });
    const doc = parseReportDocument(JSON.stringify(buildReportDocument(report, "1.0.0")));
    expect(doc.coverage!.targetConfig).toBe("ignored-flag");
    expect(doc.coverage!.scannerSelection!.only).toEqual(["weak-crypto"]);
    const raw = JSON.parse(JSON.stringify(buildReportDocument(report, "1.0.0")));
    raw.coverage.targetConfig = "<script>";
    raw.coverage.toolsNothingToScan = [{ name: 3 }, "x"];
    const junk = parseReportDocument(JSON.stringify(raw));
    expect(junk.coverage!.targetConfig).toBeUndefined();
    expect(junk.coverage!.toolsNothingToScan).toEqual([{ name: "unknown", reason: "" }]);
  });
});

describe("what the built-in rules did not look at", () => {
  test("vendored directories and over-long lines are counted and shown", async () => {
    const dir = await tempRepo({ "a.js": `${"x".repeat(3000)}\nok\n` });
    for (const name of ["node_modules", "dist", ".git"]) await mkdir(join(dir, name));
    const report = await scanDirectory(dir, { locate: () => null });
    expect(report.coverage!.excluded).toMatchObject({ skippedDirs: 2, longLines: 1 });
    const row = coverageRows(report).find((r) => r.label === "Not examined by built-in rules");
    expect(row!.value).toContain("2 vendored or build");
    expect(row!.value).toContain("1 line(s) over 2000");
    const doc = parseReportDocument(JSON.stringify(buildReportDocument(report, "1.0.0")));
    expect(doc.coverage!.excluded).toEqual(report.coverage!.excluded);
  });

  test("an unusable aegis-rules.json is not reported as honoured", async () => {
    const dir = await tempRepo({ "aegis-rules.json": "{,}" });
    const report = await scanDirectory(dir, { locate: () => null, trustTargetConfig: true });
    expect(report.coverage!.targetConfig).toBe("invalid-rules");
    expect(report.configWarnings![0]).toContain("aegis-rules.json was ignored");
  });
});
