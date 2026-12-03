import { describe, expect, test } from "bun:test";

import { buildReportDocument, parseReportDocument, reportFromDocument } from "./document.ts";
import { renderReportHtml } from "./html.ts";
import { escapeMdCell, renderReportMarkdown } from "./markdown.ts";
import type { ScanReport } from "./types.ts";

const PAYLOAD = "<img src=x onerror=alert(1)>";

function validDoc(): Record<string, unknown> {
  const report: ScanReport = {
    repo: "demo",
    target: "/tmp/demo",
    date: "2026-12-04",
    commit: "abc1234",
    counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
    findings: [
      {
        scanner: "semgrep",
        ruleId: "semgrep/r",
        message: "m",
        severity: "critical",
        location: { file: "a.js", startLine: 1 },
        fingerprint: "aaaaaaaaaaaa",
        tools: ["semgrep"],
      },
    ],
    rawFindingCount: 1,
    degraded: [],
    skipped: [],
    scanners: [{ name: "semgrep", version: "1", status: "ok", durationMs: 1 }],
  };
  return JSON.parse(JSON.stringify(buildReportDocument(report, "1.0.0")));
}

function renderBoth(raw: unknown): { html: string; md: string } {
  const report = reportFromDocument(parseReportDocument(JSON.stringify(raw)));
  return { html: renderReportHtml(report), md: renderReportMarkdown(report) };
}

describe("parseReportDocument on a hostile report.json", () => {
  test("a string in counts becomes 0 and nothing raw reaches html or md", () => {
    const doc = validDoc();
    (doc.counts as Record<string, unknown>).critical = PAYLOAD;
    (doc.counts as Record<string, unknown>).high = "7";
    (doc.counts as Record<string, unknown>).low = -3;
    (doc.counts as Record<string, unknown>).info = 1.5;
    doc.rawFindingCount = PAYLOAD;
    const parsed = parseReportDocument(JSON.stringify(doc));
    expect(parsed.counts).toEqual({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });
    const { html, md } = renderBoth(doc);
    for (const out of [html, md]) {
      expect(out).not.toContain("<img");
      expect(out).not.toContain("onerror=alert");
    }
  });

  test("degraded and skipped are forced to string arrays and rendered escaped", () => {
    const doc = validDoc();
    doc.degraded = [PAYLOAD, 5, { a: 1 }, null];
    doc.skipped = ["[x](javascript:alert(1))", PAYLOAD];
    const parsed = parseReportDocument(JSON.stringify(doc));
    expect(parsed.degraded).toEqual([PAYLOAD]);
    expect(parsed.skipped.every((v) => typeof v === "string")).toBe(true);
    const { html, md } = renderBoth(doc);
    expect(html).not.toContain("<img");
    expect(md).not.toContain("<img");
    expect(md).not.toContain("[x](javascript");
    expect(md).toContain("\\[x\\]\\(javascript");

    doc.degraded = "not-an-array";
    expect(parseReportDocument(JSON.stringify(doc)).degraded).toEqual([]);
  });

  test("an invalid severity on a finding is rejected, not rendered", () => {
    const doc = validDoc();
    (doc.findings as Record<string, unknown>[])[0]!.severity = PAYLOAD;
    expect(() => parseReportDocument(JSON.stringify(doc))).toThrow("invalid severity");
    (doc.findings as Record<string, unknown>[])[0]!.severity = "urgent";
    expect(() => parseReportDocument(JSON.stringify(doc))).toThrow("invalid severity");
  });

  test("non-string finding and tool fields are coerced, extra keys dropped", () => {
    const doc = validDoc();
    const finding = (doc.findings as Record<string, unknown>[])[0]!;
    finding.title = { toString: "x" };
    finding.cwe = [PAYLOAD, 89];
    finding.line = PAYLOAD;
    finding.evil = PAYLOAD;
    (doc.tools as Record<string, unknown>[])[0]!.status = 12;
    (doc.tools as Record<string, unknown>[])[0]!.durationMs = PAYLOAD;
    const parsed = parseReportDocument(JSON.stringify(doc));
    expect(parsed.findings[0]!.title).toBe("");
    expect(parsed.findings[0]!.cwe).toEqual([PAYLOAD]);
    expect(parsed.findings[0]!.line).toBeUndefined();
    expect("evil" in parsed.findings[0]!).toBe(false);
    expect(parsed.tools[0]!.durationMs).toBe(0);
    const { html, md } = renderBoth(doc);
    expect(html).not.toContain("<img");
    expect(md).not.toContain("<img");
  });

  test("a valid report round-trips unchanged", () => {
    const doc = validDoc();
    expect(parseReportDocument(JSON.stringify(doc))).toEqual(doc as never);
  });
});

describe("escapeMdCell", () => {
  test("escapes link and image syntax along with pipes, backticks and HTML", () => {
    expect(escapeMdCell("![alt](http://evil/x.png) [t](u)")).toBe("\\!\\[alt\\]\\(http://evil/x.png\\) \\[t\\]\\(u\\)");
    expect(escapeMdCell("a|b `c` <d>\nz")).toBe("a\\|b \\`c\\` &lt;d&gt; z");
  });
});
