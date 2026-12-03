import { fromAegisFinding, toAegisFinding } from "../core/dedupe.ts";
import type { AegisFinding, Severity } from "../core/findings.ts";
import { emptyCounts, type SeverityCounts } from "../core/severity.ts";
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

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

function str(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function optStr(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function strList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** A non-negative safe integer, or 0 — never a string that could reach a renderer. */
function count(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function optCount(value: unknown): number | undefined {
  return typeof value === "number" && Number.isFinite(value) && value >= 0 ? Math.round(value) : undefined;
}

function severityOf(value: unknown, where: string): Severity {
  if (typeof value === "string" && (SEVERITIES as readonly string[]).includes(value)) return value as Severity;
  throw new Error(`${where} has an invalid severity (expected one of ${SEVERITIES.join(", ")})`);
}

function parseTool(raw: unknown): ScannerRun {
  const t = isRecord(raw) ? raw : {};
  const ruleCount = optCount(t.ruleCount);
  return {
    name: str(t.name, "unknown"),
    version: str(t.version, "unknown"),
    status: str(t.status, "unknown"),
    durationMs: optCount(t.durationMs) ?? 0,
    ...(optStr(t.detail) ? { detail: optStr(t.detail)! } : {}),
    ...(ruleCount != null ? { ruleCount } : {}),
    ...(optStr(t.installHint) ? { installHint: optStr(t.installHint)! } : {}),
    ...(optStr(t.error) ? { error: optStr(t.error)! } : {}),
  };
}

function parseFinding(raw: unknown, index: number): AegisFinding {
  if (!isRecord(raw)) throw new Error(`finding ${index} is not an object`);
  const tool = str(raw.tool, "unknown");
  const line = optCount(raw.line);
  return {
    tool,
    ruleId: str(raw.ruleId),
    title: str(raw.title),
    severity: severityOf(raw.severity, `finding ${index}`),
    ...(optStr(raw.file) ? { file: optStr(raw.file)! } : {}),
    ...(line != null ? { line } : {}),
    cwe: strList(raw.cwe),
    owasp: strList(raw.owasp),
    ...(optStr(raw.fix) ? { fix: optStr(raw.fix)! } : {}),
    fingerprint: str(raw.fingerprint),
    tools: strList(raw.tools).length > 0 ? strList(raw.tools) : [tool],
    ...(optStr(raw.package) ? { package: optStr(raw.package)! } : {}),
  };
}

/**
 * Validates and loads a `report.json`. Throws with a readable message when it
 * is not one. The file is untrusted input (a report can come from anywhere),
 * and `aegis report` renders it into HTML and Markdown, so every field is
 * rebuilt with its declared type: counts become non-negative integers,
 * severities must be one of the five levels, and text and list fields are
 * forced to strings. Unknown extra keys are dropped.
 */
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
  const rawCounts = isRecord(raw.counts) ? raw.counts : {};
  const counts = emptyCounts();
  for (const sev of SEVERITIES) counts[sev] = count(rawCounts[sev]);
  const durationMs = optCount(raw.durationMs);
  const filesScanned = optCount(raw.filesScanned);
  const findings = raw.findings.map(parseFinding);
  return {
    schema: REPORT_SCHEMA,
    aegisVersion: str(raw.aegisVersion, "unknown"),
    repo: str(raw.repo, "unknown"),
    target: str(raw.target),
    commit: str(raw.commit, "unknown"),
    date: str(raw.date),
    ...(optStr(raw.startedAt) ? { startedAt: optStr(raw.startedAt)! } : {}),
    ...(durationMs != null ? { durationMs } : {}),
    ...(filesScanned != null ? { filesScanned } : {}),
    counts,
    rawFindingCount: count(raw.rawFindingCount) || findings.length,
    degraded: strList(raw.degraded),
    skipped: strList(raw.skipped),
    tools: raw.tools.map(parseTool),
    findings,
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
