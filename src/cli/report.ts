import { join, resolve } from "node:path";

import { writePrivateFile } from "./scan.ts";
import { parseReportDocument, reportFromDocument } from "../report/document.ts";
import { renderReportHtml } from "../report/html.ts";
import { renderReportMarkdown } from "../report/markdown.ts";
import { resolveCatalogRun } from "../report/catalog.ts";
import { findingsToSarif } from "../sarif/builder.ts";
import { USAGE_EXIT_CODE } from "../core/severity.ts";

export const REPORT_FORMATS = ["html", "md", "sarif", "json"] as const;
export type ReportFormat = (typeof REPORT_FORMATS)[number];

export type ReportFlags = {
  run?: string;
  format: ReportFormat;
  output?: string;
  help: boolean;
  usageErrors: string[];
};

export const REPORT_HELP_TEXT = [
  "  Usage",
  "    aegis report <run> [--format html|md|sarif|json] [--output <file>]",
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
  "    --help, -h                Show this help",
].join("\n");

export function parseReportFlags(args: string[]): ReportFlags {
  const flags: ReportFlags = { format: "md", help: false, usageErrors: [] };
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--help" || arg === "-h") {
      flags.help = true;
    } else if (arg === "--format" || arg === "-f" || arg.startsWith("--format=")) {
      const value = arg.startsWith("--format=") ? arg.slice("--format=".length) : args[++i];
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else if ((REPORT_FORMATS as readonly string[]).includes(value)) flags.format = value as ReportFormat;
      else flags.usageErrors.push(`Unsupported format: ${value} (use ${REPORT_FORMATS.join(" | ")})`);
    } else if (arg === "--output" || arg === "-o") {
      const value = args[++i];
      if (value === undefined) flags.usageErrors.push(`${arg} needs a value`);
      else flags.output = value;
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
  const file = Bun.file(reportPath);
  if (!(await file.exists())) {
    process.stderr.write(`[AEGIS] ${reportPath} not found (scans catalogued before aegis/v2 have no report.json).\n`);
    return 1;
  }

  let output: string;
  try {
    const doc = parseReportDocument(await file.text());
    const report = reportFromDocument(doc);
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
        output = renderReportMarkdown(report);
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
    process.stdout.write(output);
  }
  return 0;
}
