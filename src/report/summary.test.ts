import { describe, expect, test } from "bun:test";

import type { NormalizedFinding } from "../core/findings.ts";
import { countsByTool, tallySeverities } from "../core/severity.ts";
import { buildReportDocument, buildSummary, parseReportDocument } from "./document.ts";
import type { ScanReport } from "./types.ts";

const findings: NormalizedFinding[] = [
  { scanner: "trivy", ruleId: "CVE-1", message: "x", severity: "critical", location: { file: "bun.lock" }, tools: ["trivy"] },
  { scanner: "gitleaks-replacement", ruleId: "s", message: "x", severity: "high", location: { file: "a.ts", startLine: 1 }, tools: ["gitleaks-replacement", "trufflehog"] },
  { scanner: "gitleaks-replacement", ruleId: "s", message: "x", severity: "low", location: { file: "tests/a.ts", startLine: 1 }, context: "test", originalSeverity: "high" },
];

function report(): ScanReport {
  return {
    repo: "demo",
    target: "/tmp/demo",
    date: "2026-12-04",
    startedAt: "2026-12-04T00:00:00.000Z",
    commit: "abc1234",
    counts: tallySeverities(findings),
    findings,
    rawFindingCount: 4,
    degraded: ["semgrep"],
    skipped: ["gitleaks"],
    scanners: [
      { name: "semgrep", version: "1.158.0", status: "timeout", durationMs: 120000, error: "timed out after 120s" },
      { name: "trivy", version: "0.70.0", status: "ok", durationMs: 100 },
      { name: "trufflehog", version: "3.95.2", status: "ok", durationMs: 100, warning: "w" },
      { name: "gitleaks", version: "not installed", status: "skipped", durationMs: 0, installHint: "brew install gitleaks" },
      { name: "weak-crypto", version: "builtin", status: "skipped", durationMs: 0, detail: "disabled by --scanners/--scanner-disable or aegis-rules.json" },
      { name: "gitleaks-replacement", version: "builtin", status: "ok", durationMs: 10 },
    ],
  };
}

describe("countsByTool", () => {
  test("tallies by primary tool, counts merged reporters, and lists clean tools with zeros", () => {
    const by = countsByTool(findings, ["semgrep", "trivy"]);
    expect(by.trivy).toEqual({ critical: 1, high: 0, medium: 0, low: 0, info: 0, total: 1, reported: 1 });
    expect(by["gitleaks-replacement"]).toMatchObject({ high: 1, low: 1, total: 2, reported: 2 });
    expect(by.trufflehog).toMatchObject({ total: 0, reported: 1 });
    expect(by.semgrep).toMatchObject({ total: 0, reported: 0 });
    const totals = Object.values(by).reduce((n, c) => n + c.total, 0);
    expect(totals).toBe(findings.length);
  });
});

describe("buildSummary", () => {
  test("carries per-tool counts and the skipped, disabled, degraded and warning tools", () => {
    const summary = buildSummary(buildReportDocument(report(), "1.0.0"));
    expect(summary.total).toBe(3);
    expect(summary.byTool.trivy?.critical).toBe(1);
    expect(summary.byTool.semgrep?.total).toBe(0);
    expect(summary.degraded).toEqual(["semgrep"]);
    expect(summary.skipped).toEqual(["gitleaks"]);
    expect(summary.disabled).toEqual(["weak-crypto"]);
    expect(summary.warnings).toEqual(["trufflehog"]);
    const semgrep = summary.tools.find((t) => t.name === "semgrep");
    expect(semgrep).toMatchObject({ status: "timeout", error: "timed out after 120s", version: "1.158.0" });
    expect(summary.tools.find((t) => t.name === "gitleaks")).toMatchObject({ installHint: "brew install gitleaks" });
    expect(summary.tools.find((t) => t.name === "weak-crypto")?.reason).toContain("disabled");
  });

  test("works for a report.json catalogued before countsByTool existed", () => {
    const doc = buildReportDocument(report(), "1.0.0");
    delete doc.countsByTool;
    const reparsed = parseReportDocument(JSON.stringify(doc));
    expect(buildSummary(reparsed).byTool.trivy?.critical).toBe(1);
  });
});

describe("parseReportDocument — round-1 fields", () => {
  const doc = () => JSON.parse(JSON.stringify(buildReportDocument(report(), "1.0.0")));

  test("keeps package versions, path context and tool warnings", () => {
    const raw = doc();
    raw.findings[0].packageName = "lodash";
    raw.findings[0].installedVersion = "4.17.20";
    raw.findings[0].fixedVersion = "4.17.21";
    const parsed = parseReportDocument(JSON.stringify(raw));
    expect(parsed.findings[0]).toMatchObject({ packageName: "lodash", installedVersion: "4.17.20", fixedVersion: "4.17.21" });
    expect(parsed.findings.find((f) => f.file === "tests/a.ts")).toMatchObject({ context: "test", originalSeverity: "high" });
    expect(parsed.tools.find((t) => t.name === "trufflehog")?.warning).toBe("w");
  });

  test("accepts the docs context and shows it in the Markdown note", async () => {
    const raw = doc();
    raw.findings[0].context = "docs";
    raw.findings[0].originalSeverity = "high";
    const parsed = parseReportDocument(JSON.stringify(raw));
    expect(parsed.findings[0]).toMatchObject({ context: "docs", originalSeverity: "high" });
    const { contextNote } = await import("../core/path-context.ts");
    expect(contextNote({ context: "docs", originalSeverity: "high" })).toBe("docs path; was high");
  });

  test("drops an unknown context, rejects a bad originalSeverity, and recomputes countsByTool", () => {
    const raw = doc();
    raw.findings[2].context = "<script>";
    raw.countsByTool = { trivy: { critical: "lots" } };
    const parsed = parseReportDocument(JSON.stringify(raw));
    expect(parsed.findings[2]?.context).toBeUndefined();
    expect(parsed.countsByTool?.trivy?.critical).toBe(1);
    raw.findings[2].originalSeverity = "apocalyptic";
    expect(() => parseReportDocument(JSON.stringify(raw))).toThrow("originalSeverity");
  });
});

describe("renderReportMarkdown — path context", () => {
  test("shows the mark next to the capped severity", async () => {
    const { renderReportMarkdown } = await import("./markdown.ts");
    const md = renderReportMarkdown(report());
    expect(md).toContain("| low (test path; was high) |");
  });
});
