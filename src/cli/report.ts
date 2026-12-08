import { isAbsolute, join, relative, resolve, sep } from "node:path";
import { realpath } from "node:fs/promises";

import { writePrivateFile } from "./scan.ts";
import { reportFromDocument } from "../report/document.ts";
import { renderReportHtml } from "../report/html.ts";
import { renderReportMarkdown } from "../report/markdown.ts";
import { aegisHome, resolveCatalogRun } from "../report/catalog.ts";
import { readExternalReport, readSavedEvidence } from "../report/integrity.ts";
import { findingsToSarif } from "../sarif/builder.ts";
import { USAGE_EXIT_CODE } from "../core/severity.ts";
import { SEVERITY_ORDER, severityRank, type Severity } from "../core/findings.ts";
import { expandEqualsFlags } from "./args.ts";
import { writeStdout } from "../lib/ui.ts";

export const REPORT_FORMATS = ["html", "md", "sarif", "json"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export type ReportFlags = {
  run?: string;
  format: ReportFormat;
  output?: string;
  /** List only findings at this severity or worse (`--min-severity`). */
  minSeverity?: Severity;
  /** List at most this many findings, worst first (`--limit`). */
  limit?: number;
  help: boolean;
  usageErrors: string[];
};

export const REPORT_HELP_TEXT = [
  "  Usage",
  "    aegis report <run> [--format html|md|sarif|json] [--output <file>] [--min-severity <sev>] [--limit <n>]",
  "",
  "  <run>",
  "    latest                    Newest catalogued scan",
  "    <repo>                    That repo's newest scan",
  "    <repo>/<date>[/<runId>]   A specific scan (date and runId are UTC)",
  "    <path>                    A run directory or its report.json",
  "",
  "  Options",
  "    --format, -f <fmt>        html | md | sarif | json (default: md)",
  "    --output, -o <file>       Write to a file instead of stdout",
  "    --min-severity <sev>      List only critical | high | medium | low | info and worse",
  "    --limit <n>               List at most n findings, worst first",
  "                              (counts in the header always cover the whole scan)",
  "    --help, -h                Show this help",
].join("\n");

export function parseReportFlags(rawArgs: string[]): ReportFlags {
  const args = expandEqualsFlags(rawArgs);
  const flags: ReportFlags = { format: "md", help: false, usageErrors: [] };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--help" || arg === "-h") {
      flags.help = true;
    } else if (arg === "--format" || arg === "-f") {
      const value = args[++i];
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else if ((REPORT_FORMATS as readonly string[]).includes(value)) flags.format = value as ReportFormat;
      else flags.usageErrors.push(`Unsupported format: ${value} (use ${REPORT_FORMATS.join(" | ")})`);
    } else if (arg === "--output" || arg === "-o") {
      const value = args[++i];
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else flags.output = value;
    } else if (arg === "--min-severity") {
      const value = args[++i];
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else if ((SEVERITY_ORDER as readonly string[]).includes(value)) flags.minSeverity = value as Severity;
      else flags.usageErrors.push(`Unknown severity: ${value} (use ${SEVERITY_ORDER.join(" | ")})`);
    } else if (arg === "--limit") {
      const value = args[++i];
      const n = value !== undefined && /^\d+$/.test(value) ? Number.parseInt(value, 10) : NaN;
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else if (Number.isSafeInteger(n) && n > 0) flags.limit = n;
      else flags.usageErrors.push(`--limit must be a positive integer, got "${value}"`);
    } else if (arg.startsWith("-")) {
      flags.usageErrors.push(`Unknown flag: ${arg}`);
    } else if (flags.run === undefined) {
      flags.run = arg;
    } else {
      flags.usageErrors.push(`Unexpected argument: ${arg}`);
    }
  }
  if (!flags.help && flags.run === undefined && flags.usageErrors.length === 0) {
    flags.usageErrors.push("Missing <run> (try: aegis report latest)");
  }
  return flags;
}

/** Renders one catalogued scan in the requested format. Exit 0 on success, 2 on usage, 1 when the run cannot be read. */
export async function runReport(flags: ReportFlags): Promise<number> {
  if (flags.help) {
    process.stdout.write(`${REPORT_HELP_TEXT}\n`);
    return 0;
  }
  if (flags.usageErrors.length > 0) {
    for (const e of flags.usageErrors) process.stderr.write(`[AEGIS] ${e}\n`);
    process.stderr.write(`${REPORT_HELP_TEXT}\n`);
    return USAGE_EXIT_CODE;
  }

  const runDir = await resolveCatalogRun(flags.run!);
  if (!runDir) {
    process.stderr.write(`[AEGIS] No catalogued scan matches "${flags.run}". Run aegis scan first, or pass a run directory.\n`);
    return 1;
  }
  const reportPath = join(runDir, "report.json");
  let output: string;
  try {
    const root = resolve(aegisHome());
    const inside = (ref: string) => ref !== ".." && !ref.startsWith(`..${sep}`) && !isAbsolute(ref);
    let ref = relative(root, runDir);
    if (!inside(ref)) {
      const canonicalRoot = await realpath(root).catch(() => root);
      ref = relative(canonicalRoot, await realpath(runDir));
      if (inside(ref)) throw new Error("Use the original catalog path, not an external alias");
    }
    const saved = inside(ref) ? await readSavedEvidence(root, ref.split(sep).join("/"), true) : undefined;
    const doc = saved ? saved.document : await readExternalReport(reportPath);
    if (!doc) throw new Error(saved?.status === "integrity-mismatch" ? "Integrity mismatch" : "Unverified report cannot be loaded");
    if (saved?.status !== "verified") process.stderr.write("[AEGIS] Unverified report: viewing only; not verified fix evidence.\n");
    const report = reportFromDocument(doc);
    const totalFindings = report.findings.length;
    if (flags.minSeverity !== undefined || flags.limit !== undefined) {
      // Counts keep describing the whole scan; only the listed findings change.
      const keep = (s: Severity) => flags.minSeverity === undefined || severityRank(s) <= severityRank(flags.minSeverity);
      const order = report.findings
        .map((f, i) => ({ f, d: doc.findings[i]!, i }))
        .filter(({ f }) => keep(f.severity))
        .sort((a, b) => severityRank(a.f.severity) - severityRank(b.f.severity) || a.i - b.i)
        .slice(0, flags.limit ?? Number.MAX_SAFE_INTEGER);
      report.findings = order.map(({ f }) => f);
      doc.findings = order.map(({ d }) => d);
    }
    const listing = report.findings.length !== totalFindings
      ? { shown: report.findings.length, total: totalFindings, ...(flags.minSeverity ? { minSeverity: flags.minSeverity } : {}) }
      : undefined;
    switch (flags.format) {
      case "json":
        output = JSON.stringify(doc, null, 2) + "\n";
        break;
      case "sarif":
        output = JSON.stringify(findingsToSarif(report.findings, doc.aegisVersion, {
          tools: report.scanners,
          ...(report.startedAt ? { startTimeUtc: report.startedAt } : {}),
        }), null, 2) + "\n";
        break;
      case "html":
        output = renderReportHtml(report);
        break;
      case "md":
        output = renderReportMarkdown(report, listing ? { listing } : {});
        break;
    }
  } catch (error) {
    process.stderr.write(`[AEGIS] Cannot read ${reportPath}: ${error instanceof Error ? error.message : String(error)}\n`);
    return 1;
  }

  if (flags.output) {
    const outPath = resolve(flags.output);
    await writePrivateFile(outPath, output);
    process.stderr.write(`[AEGIS] ${flags.format} report written to ${outPath}\n`);
  } else {
    await writeStdout(output);
  }
  return 0;
}
