import { fromAegisFinding, toAegisFinding } from "../core/dedupe.ts";
import { CONFIDENCE_ORDER, type AegisFinding, type Confidence, type PathContext, type Severity } from "../core/findings.ts";
import { parseNpmEvidence, type NpmEvidence } from "./npm-evidence.ts";
import { countsByTool, emptyCounts, type SeverityCounts, type ToolCounts } from "../core/severity.ts";
import type { ScanCoverage, ScanReport, ScannerRun, TargetConfigUse } from "./types.ts";
import type { ProfileEvidence, ProfileFact, ProjectProfile, ReleaseKind, ReleaseTarget, WorkflowProfile } from "../core/project-profile.ts";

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
  /** What was and was not examined (added in 0.3; absent in older reports). */
  coverage?: ScanCoverage;
  npmEvidence?: NpmEvidence;
  /** What the project is and ships, each statement with its evidence (absent in older reports). */
  project?: ProjectProfile;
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
    ...(report.coverage ? { coverage: { ...report.coverage, aegisVersion } } : {}),
    ...(report.npmEvidence ? { npmEvidence: report.npmEvidence } : {}),
    ...(report.project ? { project: report.project } : {}),
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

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
    // Ran, but found no input of their kind (no workflows, no lockfile or IaC file).
    nothingToScan: doc.tools.filter((t) => t.status === "nothing-to-scan").map((t) => t.name),
    // Ran, but reported problems of their own (partial coverage).
    warnings: doc.tools.filter((t) => t.warning).map((t) => t.name),
    ...(doc.coverage ? { coverage: doc.coverage } : {}),
    ...(doc.project ? { project: doc.project } : {}),
  };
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
    ...(optStr(t.warning) ? { warning: optStr(t.warning)! } : {}),
    ...(Number.isSafeInteger(t.outputSchemaVersion) && Number(t.outputSchemaVersion) > 0 ? { outputSchemaVersion: Number(t.outputSchemaVersion) } : {}),
  };
}

const TARGET_CONFIG_USES: readonly TargetConfigUse[] = ["honoured", "ignored-flag", "ignored-remote", "ignored", "invalid-rules"];

/** Rebuilds a coverage block from untrusted JSON, or undefined when there is none. */
function parseCoverage(raw: unknown): ScanCoverage | undefined {
  if (!isRecord(raw)) return undefined;
  const mode = raw.mode === "diff" ? "diff" : "full";
  const excluded = isRecord(raw.excluded) ? raw.excluded : {};
  const changedFiles = optCount(raw.changedFiles);
  const skipped = Array.isArray(raw.toolsSkipped) ? raw.toolsSkipped.filter(isRecord) : [];
  return {
    mode,
    ...(optStr(raw.baseRef) ? { baseRef: optStr(raw.baseRef)! } : {}),
    ...(optStr(raw.mergeBase) ? { mergeBase: optStr(raw.mergeBase)! } : {}),
    ...(changedFiles != null ? { changedFiles } : {}),
    ...(optStr(raw.fallbackReason) ? { fallbackReason: optStr(raw.fallbackReason)! } : {}),
    ...(optStr(raw.commitSha) ? { commitSha: optStr(raw.commitSha)! } : {}),
    ...(typeof raw.dirty === "boolean" ? { dirty: raw.dirty } : {}),
    ...(typeof raw.builtinsRan === "boolean" ? { builtinsRan: raw.builtinsRan } : {}),
    filesScanned: count(raw.filesScanned),
    excluded: {
      ignoreRules: count(excluded.ignoreRules),
      oversized: count(excluded.oversized),
      binary: count(excluded.binary),
      other: count(excluded.other),
      ...(optCount(excluded.longLines) != null ? { longLines: count(excluded.longLines) } : {}),
      ...(optCount(excluded.skippedDirs) != null ? { skippedDirs: count(excluded.skippedDirs) } : {}),
    },
    toolsRun: strList(raw.toolsRun),
    toolsSkipped: skipped.map((t) => ({ name: str(t.name, "unknown"), reason: str(t.reason) })),
    ...(Array.isArray(raw.toolsNothingToScan)
      ? { toolsNothingToScan: raw.toolsNothingToScan.filter(isRecord).map((t) => ({ name: str(t.name, "unknown"), reason: str(t.reason) })) }
      : {}),
    ...(typeof raw.targetConfig === "string" && (TARGET_CONFIG_USES as readonly string[]).includes(raw.targetConfig)
      ? { targetConfig: raw.targetConfig as TargetConfigUse }
      : {}),
    ...(isRecord(raw.scannerSelection)
      ? { scannerSelection: { only: strList(raw.scannerSelection.only), disabled: strList(raw.scannerSelection.disabled), enableAll: raw.scannerSelection.enableAll === true } }
      : {}),
    ...(optStr(raw.aegisVersion) ? { aegisVersion: optStr(raw.aegisVersion)! } : {}),
  };
}

const RELEASE_KINDS: readonly ReleaseKind[] = ["npm", "container", "pypi", "crates", "github-release"];

function parseEvidence(raw: unknown): ProfileEvidence[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((e) => {
    const line = optCount(e.line);
    return { file: str(e.file), ...(line != null ? { line } : {}), text: str(e.text) };
  });
}

function parseFacts(raw: unknown): ProfileFact[] {
  if (!Array.isArray(raw)) return [];
  return raw.filter(isRecord).map((f) => ({ label: str(f.label), evidence: parseEvidence(f.evidence) }));
}

/** Rebuilds a project profile from untrusted JSON, or undefined when there is none. */
function parseProject(raw: unknown): ProjectProfile | undefined {
  if (!isRecord(raw)) return undefined;
  const ships: ReleaseTarget[] = (Array.isArray(raw.ships) ? raw.ships.filter(isRecord) : [])
    .filter((s) => (RELEASE_KINDS as readonly unknown[]).includes(s.kind))
    .map((s) => ({
      kind: s.kind as ReleaseKind,
      ...(optStr(s.name) ? { name: optStr(s.name)! } : {}),
      workflow: str(s.workflow),
      evidence: parseEvidence(s.evidence),
    }));
  const workflows: WorkflowProfile[] = (Array.isArray(raw.workflows) ? raw.workflows.filter(isRecord) : []).map((w) => ({
    file: str(w.file),
    publishes: strList(w.publishes).filter((k): k is ReleaseKind => (RELEASE_KINDS as readonly string[]).includes(k)),
    writePermissions: strList(w.writePermissions),
    readOnly: w.readOnly === true,
  }));
  return { kinds: parseFacts(raw.kinds), ships, notShipped: parseFacts(raw.notShipped), workflows };
}

const PATH_CONTEXTS: readonly PathContext[] = ["test", "example", "docs"];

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
    ...(optStr(raw.packageName) ? { packageName: optStr(raw.packageName)! } : {}),
    ...(optStr(raw.installedVersion) ? { installedVersion: optStr(raw.installedVersion)! } : {}),
    ...(optStr(raw.fixedVersion) ? { fixedVersion: optStr(raw.fixedVersion)! } : {}),
    ...(typeof raw.context === "string" && (PATH_CONTEXTS as readonly string[]).includes(raw.context)
      ? { context: raw.context as PathContext }
      : {}),
    ...(raw.originalSeverity != null ? { originalSeverity: severityOf(raw.originalSeverity, `finding ${index} originalSeverity`) } : {}),
    ...(optStr(raw.projectNote) ? { projectNote: optStr(raw.projectNote)! } : {}),
    ...(typeof raw.confidence === "string" && (CONFIDENCE_ORDER as readonly string[]).includes(raw.confidence)
      ? { confidence: raw.confidence as Confidence }
      : {}),
    ...(optStr(raw.likelyFalsePositive) ? { likelyFalsePositive: optStr(raw.likelyFalsePositive)! } : {}),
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
  const coverage = parseCoverage(raw.coverage);
  const npmEvidence = parseNpmEvidence(raw.npmEvidence);
  const project = parseProject(raw.project);
  const doc: AegisReportDocument = {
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
    ...(coverage ? { coverage } : {}),
    ...(npmEvidence ? { npmEvidence } : {}),
    ...(project ? { project } : {}),
  };
  // Per-tool counts are derived data: recompute them from the validated
  // findings instead of trusting the file's copy.
  doc.countsByTool = countsByTool(findings.map(fromAegisFinding), doc.tools.map((t) => t.name));
  return doc;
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
    ...(doc.coverage ? { coverage: doc.coverage } : {}),
    ...(doc.project ? { project: doc.project } : {}),
  };
}
