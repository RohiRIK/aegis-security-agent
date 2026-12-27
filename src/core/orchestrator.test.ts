import { afterEach, describe, expect, spyOn, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import * as downloader from "../lib/provisioner/downloader.ts";
import * as manager from "../lib/provisioner/manager.ts";
import { detectPlatform, getToolPath } from "../lib/provisioner/platform.ts";
import { behindToolsWarning } from "../cli/scan.ts";
import { buildReportDocument, parseReportDocument } from "../report/document.ts";
import { scannerRunner } from "../lib/scanner.ts";
import { gitleaksToNormalized, njsscanToNormalized } from "./external-scanners.ts";
import { parseSemgrepFindings, semgrepToNormalized, trufflehogToNormalized } from "./security.ts";
import { cappedWarning, classifyResult, noFilesWarning, overflowedFamilies, scanDirectory, summarizeStderr, trivyFsArgs, type ToolLocator } from "./orchestrator.ts";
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
    expect(classifyResult("semgrep", { ...base, status: "ok", exitCode: 1, stdout: "{}" }).status).toBe("ok");
    expect(classifyResult("trivy", { ...base, status: "ok", exitCode: 0, stdout: "{}" }).status).toBe("ok");
  });

  test("a success exit code with unreadable output is an error, not a clean run", () => {
    const run = (tool: "semgrep" | "trivy" | "zizmor" | "gitleaks" | "njsscan" | "trufflehog", stdout: string) =>
      classifyResult(tool, { ...base, status: "ok", exitCode: 0, stdout }).status;
    for (const tool of ["semgrep", "trivy", "zizmor", "gitleaks", "njsscan"] as const) {
      expect(run(tool, "")).toBe("error");
      expect(run(tool, "<html>proxy login</html>")).toBe("error");
      expect(run(tool, tool === "zizmor" || tool === "gitleaks" ? "{}" : "[]")).toBe("error");
      expect(run(tool, tool === "zizmor" || tool === "gitleaks" ? "[]" : "{}")).toBe("ok");
    }
    expect(run("gitleaks", "null")).toBe("ok");
    expect(run("trufflehog", "")).toBe("ok");
    expect(run("trufflehog", '{"DetectorName":"X"}\n')).toBe("ok");
    expect(run("trufflehog", '{"DetectorName":"X"}\n{"Detec')).toBe("error");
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
    expect(report.skipped).toEqual(["semgrep", "trivy", "trufflehog", "zizmor", "gitleaks", "njsscan"]);
  });

  test("selection applies to external tools too, and wins over install state", async () => {
    const dir = await tempRepo();
    const report = await scanDirectory(dir, {
      locate: nothingInstalled,
      selection: { ...emptySelection(), only: ["weak-crypto"] },
    });
    const byName = Object.fromEntries(report.scanners.map((s) => [s.name, s]));
    expect(byName.semgrep!.detail).toBe("not selected: --scanners lists only weak-crypto");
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

describe("fingerprints do not depend on where the tree is checked out", () => {
  async function scanTrufflehogFrom(dir: string, verified: boolean) {
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok",
      exitCode: 0,
      stdout: JSON.stringify({
        DetectorName: "AWS",
        Verified: verified,
        Raw: "AKIAXXXXXXXXXXXXXXXX",
        SourceMetadata: { Data: { Filesystem: { file: join(dir, "src", "k.js"), line: 4 } } },
      }),
      stderr: "",
      degraded: false,
      durationMs: 1,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrufflehog, selection: { ...emptySelection(), only: ["trufflehog"] } });
      return report.findings.find((f) => f.scanner === "trufflehog")!;
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  }

  test("the same tree scanned from two different paths yields equal fingerprints (TruffleHog, through scanDirectory)", async () => {
    const a = await tempRepo();
    const b = await tempRepo();
    const fa = await scanTrufflehogFrom(a, false);
    const fb = await scanTrufflehogFrom(b, false);
    expect(fa.location?.file).toBe("src/k.js");
    expect(fa.fingerprint).toBeDefined();
    expect(fa.fingerprint).toBe(fb.fingerprint);
  });

  test("TruffleHog's verified flag is not part of the fingerprint", async () => {
    const dir = await tempRepo();
    const off = await scanTrufflehogFrom(dir, false);
    const on = await scanTrufflehogFrom(dir, true);
    expect(on.severity).toBe("critical");
    expect(off.severity).toBe("high");
    expect(on.fingerprint).toBe(off.fingerprint);
  });

  test("Semgrep, Gitleaks and njsscan parsers fingerprint the repo-relative path", () => {
    const semgrepOut = (root: string) =>
      JSON.stringify({ results: [{ check_id: "r.x", path: `${root}/src/a.js`, extra: { severity: "ERROR", message: "m" }, start: { line: 9 } }] });
    const gitleaksOut = (root: string) => JSON.stringify([{ RuleID: "generic", File: `${root}/src/a.js`, StartLine: 9, Secret: "s3cr3t" }]);
    const njsOut = (root: string) =>
      JSON.stringify({ nodejs: { rule_x: { metadata: { severity: "ERROR" }, files: [{ file_path: `${root}/src/a.js`, match_lines: [9, 9] }] } } });

    const roots = ["/tmp/checkout-one", "/var/work/other/place"];
    const semgrep = roots.map((r) => semgrepToNormalized(parseSemgrepFindings(semgrepOut(r)), r, r)[0]!);
    const gitleaks = roots.map((r) => gitleaksToNormalized(gitleaksOut(r), r)[0]!);
    const njs = roots.map((r) => njsscanToNormalized(njsOut(r), r)[0]!);
    for (const [x, y] of [semgrep, gitleaks, njs] as const) {
      expect(x!.location?.file).toBe("src/a.js");
      expect(x!.fingerprint).toBe(y!.fingerprint);
    }
    // A different path really is a different fingerprint.
    const other = semgrepToNormalized(parseSemgrepFindings(semgrepOut("/tmp/checkout-one").replace("a.js", "b.js")), "/tmp/checkout-one", "/tmp/checkout-one")[0]!;
    expect(other.fingerprint).not.toBe(semgrep[0]!.fingerprint);
  });

  test("trufflehogToNormalized without a root keeps the path as given", () => {
    const line = JSON.stringify({ DetectorName: "AWS", Raw: "x", SourceMetadata: { Data: { Filesystem: { file: "/abs/k.js", line: 1 } } } });
    expect(trufflehogToNormalized(line)[0]!.location?.file).toBe("/abs/k.js");
  });
});

describe("target config trust", () => {
  test(".aegisignore is read only when the target config is trusted", async () => {
    const files = {
      "secrets.js": 'const key = "AKIAIOSFODNN7ABCDEFG";\n',
      ".aegisignore": "secrets.js\n",
    };
    const trustedDir = await tempRepo(files);
    const trusted = await scanDirectory(trustedDir, { locate: nothingInstalled, trustTargetConfig: true });
    const untrustedDir = await tempRepo(files);
    const untrusted = await scanDirectory(untrustedDir, { locate: nothingInstalled, trustTargetConfig: false });
    expect(trusted.findings.some((f) => f.location?.file === "secrets.js")).toBe(false);
    expect(untrusted.findings.some((f) => f.location?.file === "secrets.js")).toBe(true);
  });

  test("aegis:ignore comments work only in a trusted target", async () => {
    const dir = await tempRepo({ "a.js": `eval(process.argv[2]); // ${"aegis"}:ignore\n` });
    const hits = async (trustTargetConfig: boolean) =>
      (await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig })).findings.filter((f) => f.location?.file === "a.js").length;
    expect(await hits(true)).toBe(0);
    expect(await hits(false)).toBeGreaterThan(0);
  });

  test("a target aegis-rules.json cannot disable scanners unless trusted", async () => {
    const files = {
      "secrets.js": 'const key = "AKIAIOSFODNN7ABCDEFG";\n',
      "aegis-rules.json": JSON.stringify({ scanners: { "gitleaks-replacement": { enabled: false } } }),
    };
    const dir = await tempRepo(files);
    const ignored = await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig: false });
    expect(ignored.findings.some((f) => f.scanner === "gitleaks-replacement")).toBe(true);
    const honoured = await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig: true });
    expect(honoured.findings.some((f) => f.scanner === "gitleaks-replacement")).toBe(false);
  });

  test("built-in secret matches carry a secretHash, so different credentials on nearby lines are not merged", async () => {
    const dir = await tempRepo({
      "a.js": 'const a = "AKIAIOSFODNN7ABCDEFG";\nconst b = "AKIAJKLMNOPQRSTUVWXY";\n',
    });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const aws = report.findings.filter((f) => f.ruleId === "gitleaks-replacement/aws-access-key-id");
    expect(aws).toHaveLength(2);
    expect(JSON.stringify(report.findings)).not.toContain("AKIAIOSFODNN7ABCDEFG");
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

describe("scanDirectory — round-2 fixes", () => {
  test("a command quoted in a document is kept as docs/low; a token in the same document keeps its severity", async () => {
    const token = ["ghp", "zQ8vT2mKwRnLyHbC5dFgJsXaPeUiOwQrTvZm"].join("_"); // aegis:ignore
    const dir = await tempRepo({
      "docs/GUIDE.md": `Never run \`rm -rf /\`.\n\nrm -rf / --no-preserve-root\n\ntoken = "${token}"\n`,
      "scripts/clean.sh": "rm -rf /var/lib/app\n",
    });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const rm = report.findings.filter((f) => f.ruleId === "custom-patterns/shell-recursive-force-remove-root");
    const inDocs = rm.find((f) => f.location?.file === "docs/GUIDE.md");
    const inScript = rm.find((f) => f.location?.file === "scripts/clean.sh");
    expect(inDocs).toMatchObject({ severity: "low", context: "docs", originalSeverity: "high" });
    expect(inScript?.severity).toBe("high");
    expect(inScript?.context).toBeUndefined();
    const secret = report.findings.find((f) => f.ruleId === "gitleaks-replacement/github-token");
    expect(secret).toMatchObject({ severity: "critical" });
    expect(secret?.context).toBeUndefined();
    expect(JSON.stringify(report)).not.toContain(token);
  });

  test("a benchmark data file is marked test, not dropped", async () => {
    const dir = await tempRepo({ "bench/safety.json": '{ "state": "rm -rf / --no-preserve-root" }\n' });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    expect(report.findings.find((f) => f.location?.file === "bench/safety.json")).toMatchObject({ context: "test", severity: "low" });
  });

  test("a rule that hit the per-file cap says how many matches were left out", async () => {
    const body = Array.from({ length: 9 }, (_, i) => `const h${i} = "8.8.${i}.4";`).join("\n");
    const dir = await tempRepo({ "net.ts": body });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const run = report.scanners.find((s) => s.name === "hardcoded-ip")!;
    expect(run.status).toBe("ok");
    expect(run.warning).toContain("4 more match(es) not reported");
    expect(run.warning).toContain("at most 5 per file");
    expect(run.warning).toContain("hardcoded-ipv4 in net.ts (+4)");
    expect(report.degraded).toEqual([]);
    // A family that did not hit the cap has no warning.
    expect(report.scanners.find((s) => s.name === "weak-crypto")!.warning).toBeUndefined();
  });

  test("cappedWarning lists three files and counts the rest", () => {
    const capped = ["a", "b", "c", "d", "e"].map((f) => ({ ruleId: "hardcoded-ip/hardcoded-ipv4", file: `${f}.ts`, omitted: 2, severity: "low" as const }));
    const w = cappedWarning("hardcoded-ip", capped)!;
    expect(w).toContain("10 more match(es) not reported");
    expect(w).toContain("a.ts (+2), hardcoded-ipv4 in b.ts (+2)");
    expect(w).toContain("and 2 more");
    expect(cappedWarning("weak-crypto", capped)).toBeUndefined();
  });

  test("a URL password is one finding: the built-in rule and TruffleHog's URI hit merge", async () => {
    const dir = await tempRepo({ "src/db.ts": 'const dsn = "postgres://svcacct:Xk9mQpRt2Lw@db.corp.lan:5432/app";\n' }); // aegis:ignore
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      status: "ok",
      exitCode: 0,
      stdout:
        JSON.stringify({
          DetectorName: "URI",
          Verified: false,
          Raw: "postgres://svcacct:Xk9mQpRt2Lw@db.corp.lan", // aegis:ignore
          SourceMetadata: { Data: { Filesystem: { file: join(dir, "src/db.ts"), line: 1 } } },
        }) + "\n",
      stderr: "",
      degraded: false,
      durationMs: 5,
    });
    try {
      const report = await scanDirectory(dir, { locate: onlyTrufflehog });
      const creds = report.findings.filter((f) => f.location?.file === "src/db.ts" && (f.cwe ?? []).includes("CWE-798"));
      expect(creds).toHaveLength(1);
      expect(creds[0]!.tools).toEqual(expect.arrayContaining(["trufflehog", "gitleaks-replacement"]));
      expect(report.rawFindingCount).toBeGreaterThan(report.findings.length);
      expect(JSON.stringify(report)).not.toContain("Xk9mQpRt2Lw");
    } finally {
      run.mockRestore();
    }
  });
});

describe("scanDirectory — round-3 fixes", () => {
  test("an allowlist .gitignore that hides everything produces a warning, not a silent clean scan", async () => {
    const dir = await tempRepo({ ".gitignore": "/*\n", "src/a.ts": 'const host = "8.8.8.8";\n' });
    const report = await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig: true });
    const run = report.scanners.find((s) => s.name === "hardcoded-ip")!;
    expect(report.filesScanned).toBe(0);
    expect(run.warning).toContain("no files were scanned");
    expect(run.warning).toContain(".gitignore");
  });

  test("the same repo with a negation scans its files and carries no empty-walk warning", async () => {
    const dir = await tempRepo({ ".gitignore": "/*\n!/src/\n!/.gitignore\n", "src/a.ts": 'const host = "8.8.8.8";\n' });
    const report = await scanDirectory(dir, { locate: nothingInstalled, trustTargetConfig: true });
    expect(report.filesScanned).toBeGreaterThan(0);
    expect(report.scanners.find((s) => s.name === "hardcoded-ip")?.warning).toBeUndefined();
    expect(report.findings.some((f) => f.location?.file === "src/a.ts")).toBe(true);
  });

  test("noFilesWarning names the cause, and is silent once any file was read", () => {
    expect(noFilesWarning(3, 9)).toBeUndefined();
    expect(noFilesWarning(0, 9)).toContain("9 path(s)");
    expect(noFilesWarning(0, 0)).toContain("empty or holds only");
  });

  test("the finding-cap warning goes to the families whose findings overflowed, not to every family", () => {
    const findings = [{ scanner: "custom-patterns" }, { scanner: "custom-patterns" }, { scanner: "hardcoded-ip" }];
    expect([...overflowedFamilies(true, findings)].sort()).toEqual(["custom-patterns", "hardcoded-ip"]);
    expect(overflowedFamilies(true, findings).has("weak-crypto")).toBe(false);
    expect(overflowedFamilies(false, findings).size).toBe(0);
  });

  test("a private key in a prose document keeps its severity and carries no docs mark", async () => {
    const header = "-----BEGIN RSA PRIVATE KEY-----"; // aegis:ignore
    const dir = await tempRepo({ "docs/NOTES.md": `${header}\n` });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const key = report.findings.find((f) => f.ruleId === "gitleaks-replacement/private-key-block");
    expect(key?.severity).toBe("critical");
    expect(key?.context).toBeUndefined();
  });
});

describe("scanDirectory — IaC misconfiguration and Semgrep packs", () => {
  const trivyFixture = () => Bun.file(join(import.meta.dir, "fixtures", "trivy-fs-vuln-misconfig.json")).text();
  const ok = (stdout: string) => ({ status: "ok" as const, exitCode: 0, stdout, stderr: "", degraded: false, durationMs: 1 });

  test("Trivy runs vuln and misconfig in one run; misconfigs MEDIUM+, CVEs HIGH+", async () => {
    const dir = await tempRepo({ "main.tf": "# placeholder\n" });
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(ok(await trivyFixture()));
    try {
      const report = await scanDirectory(dir, {
        locate: (tool) => (tool === "trivy" ? "/fake/trivy" : null),
        selection: { ...emptySelection(), only: ["trivy"] },
      });
      const [argv] = run.mock.calls[0] as [string[], number];
      expect(argv.slice(1)).toEqual(trivyFsArgs(dir));
      expect(argv).toContain("vuln,misconfig");
      expect(argv).toContain("MEDIUM,HIGH,CRITICAL");

      const trivy = report.findings.filter((f) => f.scanner === "trivy");
      expect(trivy.find((f) => f.ruleId === "AWS-0107")).toMatchObject({ location: { file: "main.tf", startLine: 7 }, severity: "high" });
      expect(trivy.find((f) => f.ruleId === "DS-0004")?.severity).toBe("medium");
      expect(trivy.some((f) => f.ruleId === "CVE-2099-0001")).toBe(true);
      expect(trivy.some((f) => f.ruleId === "CVE-2099-0002")).toBe(false);
      expect(report.scanners.find((s) => s.name === "trivy")!.detail).toContain("misconfigurations");
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("exclude_paths drops misconfig findings like any other tool's", async () => {
    const dir = await tempRepo({ "aegis-rules.json": JSON.stringify({ exclude_paths: ["k8s/"] }) });
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(ok(await trivyFixture()));
    try {
      const report = await scanDirectory(dir, {
        locate: (tool) => (tool === "trivy" ? "/fake/trivy" : null),
        selection: { ...emptySelection(), only: ["trivy"] },
        trustTargetConfig: true,
      });
      const files = report.findings.map((f) => f.location?.file);
      expect(files).not.toContain("k8s/pod.yaml");
      expect(files).toContain("main.tf");
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("Semgrep gets the packs for the files in the target, and the row lists them", async () => {
    const dir = await tempRepo({ "app.py": "print(1)\n", "main.tf": "\n", "index.js": "1\n" });
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(ok(JSON.stringify({ results: [] })));
    try {
      const report = await scanDirectory(dir, {
        locate: (tool) => (tool === "semgrep" ? "/fake/semgrep" : null),
        selection: { ...emptySelection(), only: ["semgrep"] },
      });
      const [argv] = run.mock.calls[0] as [string[], number];
      expect(argv.filter((a) => a.startsWith("--config="))).toEqual([
        "--config=p/security-audit", "--config=p/secrets", "--config=p/javascript", "--config=p/python", "--config=p/terraform",
      ]);
      expect(report.scanners.find((s) => s.name === "semgrep")!.detail).toContain("p/python, p/terraform");
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("a skipped Semgrep lists only the base packs", async () => {
    const dir = await tempRepo({ "app.py": "print(1)\n" });
    const report = await scanDirectory(dir, { locate: nothingInstalled });
    const semgrep = report.scanners.find((s) => s.name === "semgrep")!;
    expect(semgrep.detail).toContain("p/security-audit, p/secrets, p/javascript");
    expect(semgrep.detail).not.toContain("p/python");
  });
});

describe("scanners left behind by an Aegis update", () => {
  const PIN = "0.77.0";
  const onlyTrivy = { ...emptySelection(), only: ["trivy"] };
  const fakeTrivy = (version: string) =>
    `#!/bin/sh\nif [ "$1" = --version ]; then echo "Version: ${version}"; exit 0; fi\necho '{"Results":[]}'\n`;

  /** An older Aegis-installed Trivy, with PATH lookups returning `onPath`. */
  async function withOldTrivy(onPath: string | null, run: (repo: string) => Promise<void>): Promise<void> {
    process.env.AEGIS_TOOLS_DIR = await tempRepo();
    await writeTrivy(getToolPath("trivy", "0.70.0", detectPlatform()), "0.70.0");
    manager._resetAutoUpdateCache();
    const which = spyOn(Bun, "which").mockReturnValue(onPath);
    try {
      await run(await tempRepo({ "a.txt": "hello" }));
    } finally {
      which.mockRestore();
      manager._setAutoUpdateOverride(undefined);
      manager._resetAutoUpdateCache();
      delete process.env.AEGIS_TOOLS_DIR;
    }
  }

  async function writeTrivy(dir: string, version: string): Promise<string> {
    const path = join(dir, "trivy");
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, fakeTrivy(version), { mode: 0o755 });
    return path;
  }

  test("with no other copy the tool is skipped, named with its versions, and nothing is downloaded", async () => {
    await withOldTrivy(null, async (repo) => {
      const download = spyOn(downloader, "atomicDownload");
      try {
        const report = await scanDirectory(repo, { selection: onlyTrivy });
        const trivy = report.scanners.find((s) => s.name === "trivy")!;
        expect(trivy).toMatchObject({ status: "skipped", version: "not installed", installHint: "aegis tools install trivy" });
        expect(trivy.warning).toContain(`installed trivy 0.70.0, but this version of Aegis needs ${PIN}, so it did not run`);
        expect(report.skipped).toEqual(["trivy"]);
        expect(report.degraded).toEqual([]);
        expect(behindToolsWarning(report)).toBe(
          `WARNING: scanners behind this version of Aegis: trivy 0.70.0 (needs ${PIN}). Update with: aegis tools install trivy`,
        );
        expect(download).not.toHaveBeenCalled();

        // The saved report keeps its fields: the warning is there, the internal list is not.
        const doc = buildReportDocument(report, "test");
        expect(doc).not.toHaveProperty("behindTools");
        expect(parseReportDocument(JSON.stringify(doc)).tools).toEqual(doc.tools);
      } finally {
        download.mockRestore();
      }
    });
  });

  test("a different version on PATH still runs, with a warning", async () => {
    const onPath = await writeTrivy(await tempRepo(), "0.60.0");
    await withOldTrivy(onPath, async (repo) => {
      const report = await scanDirectory(repo, { selection: onlyTrivy });
      const trivy = report.scanners.find((s) => s.name === "trivy")!;
      expect(trivy.status).toBe("nothing-to-scan");
      // The version probe is cached per process, so other tests decide which number is shown.
      expect(trivy.warning).toContain("another copy from PATH (");
      expect(report.behindTools).toEqual([{ name: "trivy", installed: "0.70.0", required: PIN }]);
    });
  });

  test("a disabled tool is not reported", async () => {
    await withOldTrivy(null, async (repo) => {
      const report = await scanDirectory(repo, { selection: { ...emptySelection(), only: ["weak-crypto"] } });
      expect(report.behindTools).toBeUndefined();
      expect(behindToolsWarning(report)).toBeNull();
    });
  });

  test("with auto-update on, the scan installs the pin first and runs it", async () => {
    await withOldTrivy(null, async (repo) => {
      manager._setAutoUpdateOverride(true);
      const download = spyOn(downloader, "atomicDownload").mockImplementation(async (_url, dir) => ({ success: true, toolPath: await writeTrivy(dir, PIN) }));
      try {
        const report = await scanDirectory(repo, { selection: onlyTrivy });
        expect(download).toHaveBeenCalledTimes(1);
        expect(report.scanners.find((s) => s.name === "trivy")!.status).toBe("nothing-to-scan");
        expect(report.behindTools).toBeUndefined();
        expect(manager.findOlderCopies("trivy")).toEqual([]);
      } finally {
        download.mockRestore();
      }
    });
  });

  test("several tools behind get one command", () => {
    const behindTools = [
      { name: "trivy", installed: "0.70.0", required: PIN },
      { name: "semgrep", installed: "1.158.0", required: "1.190.0" },
    ];
    expect(behindToolsWarning({ behindTools } as never)).toEndWith(
      `trivy 0.70.0 (needs ${PIN}), semgrep 1.158.0 (needs 1.190.0). Update with: aegis tools install`,
    );
  });
});
