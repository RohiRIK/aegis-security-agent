import { stripControls } from "../lib/terminal.ts";
import { SEVERITY_ORDER, severityRank, type NormalizedFinding } from "../core/findings.ts";
import { contextNote } from "../core/path-context.ts";
import { coverageRows } from "./coverage.ts";
import { projectRows } from "./project.ts";
import { fixGuidance } from "./fix-guide.ts";
import type { ScanReport } from "./types.ts";

/**
 * Escapes text for a Markdown table cell: backslashes, pipes, backticks, link
 * and image syntax (`[ ] ( ) !`), HTML angle brackets, newlines and control
 * characters.
 */
export function escapeMdCell(value: string): string {
  return stripControls(value.replace(/\r?\n/g, " "))
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/[[\]()!]/g, (c) => `\\${c}`)
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;");
}

function location(f: NormalizedFinding): string {
  if (f.location) return `${f.location.file}${f.location.startLine != null ? `:${f.location.startLine}` : ""}`;
  return f.package ?? "—";
}

function duration(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

export type MarkdownOptions = {
  /** Set when the findings were filtered (`aegis report --min-severity / --limit`). */
  listing?: { shown: number; total: number; minSeverity?: string };
};

/** Plain Markdown report (GitHub-flavoured tables). Same data as the HTML report. */
export function renderReportMarkdown(report: ScanReport, options: MarkdownOptions = {}): string {
  const c = report.counts;
  const lines: string[] = [];
  lines.push(`# Aegis scan — ${escapeMdCell(report.repo)}`);
  lines.push("");
  lines.push(`- Target: \`${report.target.replace(/[`\r\n]/g, "")}\``);
  lines.push(`- Commit: ${escapeMdCell(report.commit)}`);
  lines.push(`- Date (UTC): ${escapeMdCell(report.startedAt ?? report.date)}`);
  if (report.toolVersion) lines.push(`- Aegis: ${escapeMdCell(report.toolVersion)}`);
  const dedupe =
    report.rawFindingCount != null && report.rawFindingCount !== (options.listing?.total ?? report.findings.length)
      ? ` (${Number(report.rawFindingCount) | 0} before de-duplication)`
      : "";
  lines.push(`- Findings: ${options.listing?.total ?? report.findings.length}${dedupe} — critical ${Number(c.critical) | 0}, high ${Number(c.high) | 0}, medium ${Number(c.medium) | 0}, low ${Number(c.low) | 0}, info ${Number(c.info) | 0}`);
  if (report.degraded.length > 0) lines.push(`- **Degraded (timed out or crashed):** ${report.degraded.map(escapeMdCell).join(", ")}`);
  if (report.skipped && report.skipped.length > 0) lines.push(`- Skipped (not installed): ${report.skipped.map(escapeMdCell).join(", ")}`);
  lines.push("");

  const project = projectRows(report);
  if (project.length > 0) {
    lines.push("## Project");
    lines.push("");
    for (const row of project) lines.push(`- **${row.label}:** ${escapeMdCell(row.value)}`);
    lines.push("");
  }

  const coverage = coverageRows(report);
  if (coverage.length > 0) {
    lines.push("## Coverage");
    lines.push("");
    for (const row of coverage) lines.push(`- **${row.label}:** ${escapeMdCell(row.value)}`);
    lines.push("");
  }

  lines.push("## Findings");
  lines.push("");
  if (options.listing) {
    const { shown, total, minSeverity } = options.listing;
    lines.push(`_Showing ${shown} of ${total} findings${minSeverity ? `, ${escapeMdCell(minSeverity)} and worse` : ""}, worst first._`);
    lines.push("");
  }
  if (report.findings.length === 0) {
    lines.push("No findings.");
  } else {
    lines.push("| Severity | Rule | Location | Tools | CWE | Fix |");
    lines.push("|---|---|---|---|---|---|");
    const sorted = [...report.findings].sort(
      (a, b) => severityRank(a.severity) - severityRank(b.severity) || location(a).localeCompare(location(b)),
    );
    for (const f of sorted) {
      lines.push(
        `| ${escapeMdCell(f.severity)}${contextNote(f) ? ` (${escapeMdCell(contextNote(f)!)})` : ""}${f.projectNote ? ` (${escapeMdCell(f.projectNote)})` : ""} | ${escapeMdCell(f.ruleId)}<br>${escapeMdCell(f.message)}${f.likelyFalsePositive ? `<br>Likely false positive (low confidence): ${escapeMdCell(f.likelyFalsePositive)}` : ""} | ${escapeMdCell(location(f))} | ${escapeMdCell((f.tools ?? [f.scanner]).join(", "))} | ${escapeMdCell((f.cwe ?? []).join(", ") || "—")} | ${escapeMdCell(fixGuidance(f))} |`,
      );
    }
  }
  lines.push("");

  lines.push("## Tools");
  lines.push("");
  lines.push("| Tool | Version | Status | Duration | Notes |");
  lines.push("|---|---|---|---|---|");
  for (const s of report.scanners) {
    const notes = [s.error, s.warning, s.installHint ? `install: ${s.installHint}` : undefined, s.detail].filter(Boolean).join(" — ");
    lines.push(
      `| ${escapeMdCell(s.name)} | ${escapeMdCell(s.version)} | ${escapeMdCell(s.status)} | ${s.status === "skipped" ? "—" : duration(s.durationMs)} | ${escapeMdCell(notes || "—")} |`,
    );
  }
  lines.push("");
  lines.push(`_Severity order: ${SEVERITY_ORDER.join(" > ")}. Aegis reports findings; it does not block or gate._`);
  lines.push("");
  return lines.join("\n");
}
