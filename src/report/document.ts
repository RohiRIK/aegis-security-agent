import { fromAegisFinding, toAegisFinding } from "../core/dedupe.ts";
import type { AegisFinding } from "../core/findings.ts";
import { countsByTool, emptyCounts, type SeverityCounts, type ToolCounts } from "../core/severity.ts";
import type { ScanReport, ScannerRun } from "./types.ts";

export const REPORT_SCHEMA = "aegis/v2";

/**
 * Canonical scan result, written to `report.json` in the catalog and printed by
 * `aegis scan --json`. HTML, Markdown and SARIF are all rendered from it.
 * Contains no plaintext secrets and no secret hashes.
 */
export type AegisReportDocument = {
  schema: typeof REPORT_SCHEMA;
  aegisVersion: string;
  repo: string;
  target: string;
  commit: string;
  /** UTC date, `YYYY-MM-DD`. */
  date: string;
  /** ISO-8601 UTC. */
  startedAt?: string;
  durationMs?: number;
  filesScanned?: number;
  counts: SeverityCounts;
  /** Per-tool counts (primary tool, and every tool that reported), see `countsByTool`. */
  countsByTool?: Record<string, ToolCounts>;
  /** Findings before cross-tool de-duplication. */
  rawFindingCount: number;
  /** Tools that timed out or crashed. */
  degraded: string[];
  /** Tools skipped because they are not installed. */
  skipped: string[];
  /** Every tool: version, status, duration, configuration, error or install hint. */
  tools: ScannerRun[];
  findings: AegisFinding[];
};

export function buildReportDocument(report: ScanReport, aegisVersion: string): AegisReportDocument {
  return {
    schema: REPORT_SCHEMA,
    aegisVersion,
    repo: report.repo,
    target: report.target,
    commit: report.commit,
    date: report.date,
    ...(report.startedAt ? { startedAt: report.startedAt } : {}),
    ...(report.durationMs != null ? { durationMs: Math.round(report.durationMs) } : {}),
    ...(report.filesScanned != null ? { filesScanned: report.filesScanned } : {}),
    counts: report.counts,
    countsByTool: countsByTool(report.findings, report.scanners.map((s) => s.name)),
    rawFindingCount: report.rawFindingCount ?? report.findings.length,
    degraded: report.degraded,
    skipped: report.skipped ?? [],
    tools: report.scanners.map((s) => ({ ...s, durationMs: Math.round(s.durationMs) })),
    findings: report.findings.map(toAegisFinding),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Validates and loads a `report.json`. Throws with a readable message when it is not one. */
/**
 * `summary.json` — the small file a cron job or dashboard reads. Per-tool
 * counts and tool status (version, ok/timeout/error/skipped, why) included, so
 * nobody has to parse `report.json` to see which tool found what or which
 * tool did not run.
 */
export function buildSummary(doc: AegisReportDocument) {
  return {
    schema: doc.schema,
    aegisVersion: doc.aegisVersion,
    repo: doc.repo,
    target: doc.target,
    date: doc.date,
    ...(doc.startedAt ? { startedAt: doc.startedAt } : {}),
    commit: doc.commit,
    findings: doc.counts,
    total: doc.findings.length,
    rawFindingCount: doc.rawFindingCount,
    byTool: doc.countsByTool ?? countsByTool(doc.findings.map(fromAegisFinding), doc.tools.map((t) => t.name)),
    tools: doc.tools.map((t) => ({
      name: t.name,
      version: t.version,
      status: t.status,
      ...(t.error ? { error: t.error } : {}),
      ...(t.warning ? { warning: t.warning } : {}),
      ...(t.installHint ? { installHint: t.installHint } : {}),
      ...(t.status === "skipped" && !t.installHint && t.detail ? { reason: t.detail } : {}),
    })),
    degraded: doc.degraded,
    skipped: doc.skipped,
    // Turned off by flag or aegis-rules.json — not the same as not installed.
    disabled: doc.tools.filter((t) => t.status === "skipped" && !t.installHint).map((t) => t.name),
    // Ran, but reported problems of their own (partial coverage).
    warnings: doc.tools.filter((t) => t.warning).map((t) => t.name),
  };
}

export function parseReportDocument(text: string): AegisReportDocument {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    throw new Error("not valid JSON");
  }
  if (!isRecord(raw) || raw.schema !== REPORT_SCHEMA) {
    throw new Error(`not an ${REPORT_SCHEMA} report (missing or different "schema")`);
  }
  if (!Array.isArray(raw.findings) || !Array.isArray(raw.tools)) {
    throw new Error("report is missing findings or tools");
  }
  const doc = raw as unknown as AegisReportDocument;
  return {
    ...doc,
    counts: { ...emptyCounts(), ...(isRecord(raw.counts) ? (raw.counts as Partial<SeverityCounts>) : {}) },
    degraded: Array.isArray(raw.degraded) ? (raw.degraded as string[]) : [],
    skipped: Array.isArray(raw.skipped) ? (raw.skipped as string[]) : [],
    findings: doc.findings.map((f) => ({ ...f, cwe: f.cwe ?? [], owasp: f.owasp ?? [], tools: f.tools ?? [f.tool] })),
  };
}

/** Rebuilds the renderer input from a canonical document. */
export function reportFromDocument(doc: AegisReportDocument): ScanReport {
  return {
    repo: doc.repo,
    target: doc.target,
    date: doc.date,
    ...(doc.startedAt ? { startedAt: doc.startedAt } : {}),
    commit: doc.commit,
    counts: doc.counts,
    findings: doc.findings.map(fromAegisFinding),
    rawFindingCount: doc.rawFindingCount,
    degraded: doc.degraded,
    skipped: doc.skipped,
    scanners: doc.tools,
    toolVersion: doc.aegisVersion,
    ...(doc.durationMs != null ? { durationMs: doc.durationMs } : {}),
    ...(doc.filesScanned != null ? { filesScanned: doc.filesScanned } : {}),
  };
}
