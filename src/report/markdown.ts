import { SEVERITY_ORDER, severityRank, type NormalizedFinding } from "../core/findings.ts";
import { contextNote } from "../core/path-context.ts";
import { fixGuidance } from "./fix-guide.ts";
import type { ScanReport } from "./types.ts";

/** Escapes text for a Markdown table cell: pipes, newlines, backticks and HTML. */
export function escapeMdCell(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "\\`")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/\r?\n/g, " ");
}

function location(f: NormalizedFinding): string {
  if (f.location) return `${f.location.file}${f.location.startLine != null ? `:${f.location.startLine}` : ""}`;
  return f.package ?? "—";
}

function duration(ms: number): string {
  return ms >= 1000 ? `${(ms / 1000).toFixed(1)} s` : `${Math.round(ms)} ms`;
}

/** Plain Markdown report (GitHub-flavoured tables). Same data as the HTML report. */
export function renderReportMarkdown(report: ScanReport): string {
  const c = report.counts;
  const lines: string[] = [];
  lines.push(`# Aegis scan — ${escapeMdCell(report.repo)}`);
  lines.push("");
  lines.push(`- Target: \`${report.target.replace(/`/g, "")}\``);
  lines.push(`- Commit: ${escapeMdCell(report.commit)}`);
  lines.push(`- Date (UTC): ${escapeMdCell(report.startedAt ?? report.date)}`);
  if (report.toolVersion) lines.push(`- Aegis: ${escapeMdCell(report.toolVersion)}`);
  const dedupe =
    report.rawFindingCount != null && report.rawFindingCount !== report.findings.length
      ? ` (${report.rawFindingCount} before de-duplication)`
      : "";
  lines.push(`- Findings: ${report.findings.length}${dedupe} — critical ${c.critical}, high ${c.high}, medium ${c.medium}, low ${c.low}, info ${c.info}`);
  if (report.degraded.length > 0) lines.push(`- **Degraded (timed out or crashed):** ${report.degraded.join(", ")}`);
  if (report.skipped && report.skipped.length > 0) lines.push(`- Skipped (not installed): ${report.skipped.join(", ")}`);
  lines.push("");

  lines.push("## Findings");
  lines.push("");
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
        `| ${f.severity}${contextNote(f) ? ` (${contextNote(f)})` : ""} | ${escapeMdCell(f.ruleId)}<br>${escapeMdCell(f.message)} | ${escapeMdCell(location(f))} | ${escapeMdCell((f.tools ?? [f.scanner]).join(", "))} | ${escapeMdCell((f.cwe ?? []).join(", ") || "—")} | ${escapeMdCell(fixGuidance(f))} |`,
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
