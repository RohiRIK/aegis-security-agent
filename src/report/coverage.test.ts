import { describe, expect, test } from "bun:test";

import { emptyCounts } from "../core/severity.ts";
import { coverageRows } from "./coverage.ts";
import { buildReportDocument, buildSummary, parseReportDocument, reportFromDocument } from "./document.ts";
import { renderReportHtml } from "./html.ts";
import { renderReportMarkdown } from "./markdown.ts";
import type { ScanCoverage, ScanReport } from "./types.ts";

const SHA = "0123456789abcdef0123456789abcdef01234567";

function coverage(overrides?: Partial<ScanCoverage>): ScanCoverage {
  return {
    mode: "diff",
    baseRef: "origin/main",
    mergeBase: "fedcba9876543210fedcba9876543210fedcba98",
    changedFiles: 4,
    commitSha: SHA,
    dirty: true,
    filesScanned: 3,
    excluded: { ignoreRules: 2, oversized: 1, binary: 5, other: 0 },
    toolsRun: ["semgrep", "weak-crypto"],
    toolsSkipped: [
      { name: "trivy", reason: "diff mode: no dependency manifest or lockfile changed" },
      { name: "gitleaks", reason: "not installed (brew install gitleaks)" },
    ],
    ...overrides,
  };
}

function report(cov?: ScanCoverage): ScanReport {
  return {
    repo: "demo",
    target: "/tmp/demo",
    date: "2026-12-04",
    commit: "0123456",
    counts: emptyCounts(),
    findings: [],
    degraded: [],
    scanners: [{ name: "semgrep", version: "1", status: "ok", durationMs: 1 }],
    toolVersion: "0.3.0",
    ...(cov ? { coverage: cov } : {}),
  };
}

describe("coverage section", () => {
  test("rows state the mode, base, revision, exclusions, tools and version", () => {
    const rows = Object.fromEntries(coverageRows(report(coverage())).map((r) => [r.label, r.value]));
    expect(rows.Mode).toContain("diff");
    expect(rows.Mode).toContain("origin/main");
    expect(rows.Mode).toContain("merge-base fedcba987654");
    expect(rows.Mode).toContain("4 changed file(s)");
    expect(rows.Revision).toBe(`${SHA} + uncommitted changes (working tree dirty)`);
    expect(rows["Files read by built-in rules"]).toStartWith("3");
    expect(rows["Excluded by built-in rules"]).toContain("2 path(s) by ignore rules");
    expect(rows["Excluded by built-in rules"]).toContain("1 oversized, 5 binary");
    expect(rows["Tools run"]).toBe("semgrep, weak-crypto");
    expect(rows["Tools skipped"]).toContain("trivy (diff mode: no dependency manifest or lockfile changed)");
    expect(rows.Aegis).toBe("0.3.0");
  });

  test("full mode, a diff fallback, and a tree outside git", () => {
    const full = coverageRows(report(coverage({ mode: "full", baseRef: undefined, mergeBase: undefined, changedFiles: undefined })));
    expect(full[0]!.value).toBe("full — the whole target");
    const fallback = coverageRows(report(coverage({ mode: "full", fallbackReason: "the target is not inside a git work tree", commitSha: undefined, dirty: undefined })));
    expect(fallback[0]!.value).toContain("--diff was requested but not possible (the target is not inside a git work tree)");
    expect(fallback[1]!.value).toBe("not a git checkout (no revision)");
  });

  test("an older report without coverage renders no section", () => {
    expect(coverageRows(report())).toEqual([]);
    expect(renderReportMarkdown(report())).not.toContain("## Coverage");
    expect(renderReportHtml(report())).not.toContain("<h2>Coverage</h2>");
  });

  test("markdown and HTML render it, escaped", () => {
    const hostile = report(coverage({ baseRef: "<img src=x>|`x`" }));
    const md = renderReportMarkdown(hostile);
    expect(md).toContain("## Coverage");
    expect(md).toContain("- **Mode:** diff");
    expect(md).not.toContain("<img");
    const html = renderReportHtml(hostile);
    expect(html).toContain("<h2>Coverage</h2>");
    expect(html).toContain("&lt;img src=x&gt;");
    expect(html).not.toContain("<img src=x>");
  });

  test("external-only scan does not present built-in zero counts as scan coverage", () => {
    const external = {
      ...report(coverage({ mode: "full", builtinsRan: false, filesScanned: 0, toolsRun: ["semgrep"] })),
      filesScanned: 0,
    };
    const doc = buildReportDocument(external, "9.9.9");
    expect(buildSummary(doc).coverage?.builtinsRan).toBe(false);
    const reloaded = reportFromDocument(parseReportDocument(JSON.stringify(doc)));
    expect(reloaded.coverage?.builtinsRan).toBe(false);
    expect(reloaded.coverage?.filesScanned).toBe(0);
    for (const rendered of [renderReportHtml(reloaded), renderReportMarkdown(reloaded)]) {
      expect(rendered).toContain("External scanner file counts are not tracked here.");
      expect(rendered).toContain("semgrep");
      expect(rendered).not.toContain("Excluded by built-in rules");
      expect(rendered).not.toContain("Files read by built-in rules");
      expect(rendered).not.toContain("0 files read by built-in rules");
      expect(rendered).not.toContain("0 files scanned");
    }
  });

  test("a built-in scan that read no files still reports zero", () => {
    const rows = coverageRows(report(coverage({ builtinsRan: true, filesScanned: 0 })));
    expect(rows).toContainEqual({ label: "Files read by built-in rules", value: "0" });
  });

  test("document and summary.json carry it (additively), stamped with the Aegis version, and it survives a reload", () => {
    const doc = buildReportDocument(report(coverage()), "9.9.9");
    expect(doc.coverage?.aegisVersion).toBe("9.9.9");
    expect(doc.schema).toBe("aegis/v2");
    const summary = buildSummary(doc);
    expect(summary.coverage).toEqual(doc.coverage);
    const reloaded = parseReportDocument(JSON.stringify(doc));
    expect(reloaded.coverage).toEqual(doc.coverage);
    expect(reportFromDocument(reloaded).coverage).toEqual(doc.coverage);
  });

  test("reports without coverage still load, and hostile coverage values are coerced", () => {
    const old = buildReportDocument(report(), "0.2.0");
    expect("coverage" in old).toBe(false);
    expect("coverage" in buildSummary(old)).toBe(false);
    expect(parseReportDocument(JSON.stringify(old)).coverage).toBeUndefined();

    const raw = { ...old, coverage: { mode: "weird", filesScanned: "7", excluded: { binary: -1 }, toolsRun: [1, "semgrep"], dirty: "yes" } };
    const cov = parseReportDocument(JSON.stringify(raw)).coverage!;
    expect(cov.mode).toBe("full");
    expect(cov.filesScanned).toBe(0);
    expect(cov.excluded).toEqual({ ignoreRules: 0, oversized: 0, binary: 0, other: 0 });
    expect(cov.toolsRun).toEqual(["semgrep"]);
    expect(cov.dirty).toBeUndefined();
  });
});
