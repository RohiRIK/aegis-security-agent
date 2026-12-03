import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as manager from "../lib/provisioner/manager.ts";
import { scannerRunner } from "../lib/scanner.ts";
import { classifyResult, scanDirectory, summarizeStderr, type ToolLocator } from "./orchestrator.ts";
import { emptySelection } from "./rules-config.ts";

const nothingInstalled: ToolLocator = () => null;
const onlyTrufflehog: ToolLocator = (tool) => (tool === "trufflehog" ? "/fake/trufflehog" : null);

const dirs: string[] = [];
async function tempRepo(files: Record<string, string> = {}): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "aegis-orch-"));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) await Bun.write(join(dir, name), body);
  return dir;
}

afterEach(async () => {
  while (dirs.length > 0) await rm(dirs.pop()!, { recursive: true, force: true });
});

describe("classifyResult", () => {
  const base = { stdout: "", stderr: "", degraded: false, durationMs: 1000 };
  test("accepted exit codes are ok", () => {
    expect(classifyResult("semgrep", { ...base, status: "ok", exitCode: 1 }).status).toBe("ok");
    expect(classifyResult("trivy", { ...base, status: "ok", exitCode: 0 }).status).toBe("ok");
  });

  test("an unexpected exit code is an error with the stderr tail", () => {
    const r = classifyResult("trivy", { ...base, status: "ok", exitCode: 2, stderr: "line1\nFATAL db download failed\n" });
    expect(r.status).toBe("error");
    expect(r.error).toContain("exit 2");
    expect(r.error).toContain("FATAL db download failed");
  });

  test("timeouts and spawn errors are surfaced", () => {
    expect(classifyResult("semgrep", { ...base, status: "timeout", exitCode: -1, durationMs: 5000 })).toEqual({ status: "timeout", error: "timed out after 5s" });
    expect(classifyResult("semgrep", { ...base, status: "error", exitCode: -1, stderr: "ENOENT" })).toEqual({ status: "error", error: "ENOENT" });
  });

  test("summarizeStderr keeps the last lines and caps length", () => {
    expect(summarizeStderr("a\n\nb\nc\nd\n")).toBe("b | c | d");
    expect(summarizeStderr("x".repeat(500)).length).toBe(300);
  });
});

describe("scanDirectory", () => {
  test("missing tools are skipped with an install hint, not degraded", async () => {
    const dir = await tempRepo({ "a.txt": "hello" });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const semgrep = report.scanners.find((s) => s.name === "semgrep")!;
    expect(semgrep.status).toBe("skipped");
    expect(semgrep.installHint).toBe("aegis tools install semgrep");
    expect(report.degraded).toEqual([]);
    expect(report.skipped).toEqual(["semgrep", "trivy", "trufflehog", "gitleaks", "njsscan"]);
  });

  test("selection applies to external tools too, and wins over install state", async () => {
    const dir = await tempRepo();
    const report = await scanDirectory(dir, {
      locate: nothingInstalled,
      selection: { ...emptySelection(), only: ["weak-crypto"] },
    });
    const byName = Object.fromEntries(report.scanners.map((s) => [s.name, s]));
    expect(byName.semgrep!.detail).toContain("disabled");
    expect(byName.semgrep!.installHint).toBeUndefined();
    expect(byName["weak-crypto"]!.status).toBe("ok");
    expect(byName["custom-patterns"]!.status).toBe("skipped");
    expect(report.skipped).toEqual([]);
  });

  test("a crashing tool is degraded with its error, and its output is not parsed", async () => {
    const dir = await tempRepo();
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok",
      exitCode: 2,
      stdout: '{"DetectorName":"AWS","Raw":"x"}',
      stderr: "panic: boom",
      degraded: false,
      durationMs: 5,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrufflehog });
      const th = report.scanners.find((s) => s.name === "trufflehog")!;
      expect(th.status).toBe("error");
      expect(th.error).toBe("exit 2: panic: boom");
      expect(report.degraded).toEqual(["trufflehog"]);
      expect(report.findings.filter((f) => f.scanner === "trufflehog")).toEqual([]);
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("TruffleHog runs with --no-update --no-verification and the --timeout budget", async () => {
    const dir = await tempRepo();
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok",
      exitCode: 0,
      stdout: JSON.stringify({
        DetectorName: "PrivateKey",
        Verified: false,
        Raw: "-----BEGIN KEY-----abc",
        SourceMetadata: { Data: { Filesystem: { file: join(dir, "k.pem"), line: 1 } } },
      }),
      stderr: "",
      degraded: false,
      durationMs: 5,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrufflehog, timeoutMs: 7_000 });
      const [argv, budget] = run.mock.calls[0] as [string[], number];
      expect(argv).toContain("--no-update");
      expect(argv).toContain("--no-verification");
      expect(budget).toBe(7_000);
      const finding = report.findings.find((f) => f.scanner === "trufflehog")!;
      expect(finding.location?.file).toBe("k.pem");
      expect(finding.message).toContain("not verified");
      expect(JSON.stringify(report.findings)).not.toContain("BEGIN KEY");
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("--verify-secrets drops --no-verification only", async () => {
    const dir = await tempRepo();
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok", exitCode: 0, stdout: "", stderr: "", degraded: false, durationMs: 1,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrufflehog, verifySecrets: true });
      const [argv] = run.mock.calls[0] as [string[], number];
      expect(argv).not.toContain("--no-verification");
      expect(argv).toContain("--no-update");
      expect(report.scanners.find((s) => s.name === "trufflehog")!.detail).toContain("verification ON");
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });
});

describe("scanDirectory — round-1 fixes", () => {
  test("a secret on a test path stays in the report, marked test and capped at low", async () => {
    const token = ["ghp", "zQ8vT2mKwRnLyHbC5dFgJsXaPeUiOwQrTvZm"].join("_"); // aegis:ignore
    const dir = await tempRepo({ "creds.test.ts": `const t = "${token}";\n`, "src.ts": `const t = "${token}";\n` });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const hits = report.findings.filter((f) => f.ruleId === "gitleaks-replacement/github-token");
    const test = hits.find((f) => f.location?.file === "creds.test.ts");
    const prod = hits.find((f) => f.location?.file === "src.ts");
    expect(test).toMatchObject({ severity: "low", context: "test", originalSeverity: "critical" });
    expect(prod?.severity).toBe("critical");
    expect(prod?.context).toBeUndefined();
    expect(report.counts.critical).toBe(1);
    expect(JSON.stringify(report)).not.toContain(token);
  });

  test("Semgrep's own parse errors surface as a warning on an ok run", async () => {
    const dir = await tempRepo({ "a.txt": "hello" });
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok",
      exitCode: 0,
      stdout: JSON.stringify({ results: [], errors: [{ type: ["PartialParsing"], level: "warn", path: join(dir, "x.tsx") }] }),
      stderr: "",
      degraded: false,
      durationMs: 5,
    });
    try {
      const report = await scanDirectory(dir, { locate: (tool) => (tool === "semgrep" ? "/fake/semgrep" : null) });
      const semgrep = report.scanners.find((s) => s.name === "semgrep")!;
      expect(semgrep.status).toBe("ok");
      expect(semgrep.warning).toBe("semgrep reported 1 error(s) — PartialParsing in 1 file(s): x.tsx");
      expect(report.degraded).toEqual([]);
    } finally {
      run.mockRestore();
    }
  });
});
