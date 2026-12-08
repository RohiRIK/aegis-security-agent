import type { AegisReportDocument } from "./document.ts";
import type { AegisFinding } from "../core/findings.ts";
import { severityRank } from "../core/findings.ts";
import { confidenceRank } from "../core/confidence.ts";

const advisory = /^(?:CVE-\d{4}-\d{4,12}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/;
const stable = /^(?:0|[1-9]\d{0,9})\.(?:0|[1-9]\d{0,9})\.(?:0|[1-9]\d{0,9})$/;
const knownTools = new Set(["trivy", "semgrep", "trufflehog", "zizmor", "gitleaks", "njsscan", "gitleaks-replacement", "custom-patterns", "path-traversal", "hardcoded-ip", "weak-crypto", "network-exposure", "agent-config"]);
const knownStatus = new Set(["ok", "cached", "nothing-to-scan", "error", "timeout", "skipped"]);
const unknown = "unknown";

export function provenance(doc: AegisReportDocument) {
  const revision = doc.coverage?.commitSha;
  return {
    revision: revision && /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(revision) ? revision : unknown,
    dirty: doc.coverage?.dirty ?? unknown,
    scope: doc.coverage?.mode ?? unknown,
    tools: doc.tools.map(tool => ({
      scanner: knownTools.has(tool.name) ? tool.name : unknown,
      binaryVersion: /^(?:builtin|v?\d{1,6}\.\d{1,6}(?:\.\d{1,6})?)$/.test(tool.version) ? tool.version : unknown,
      status: knownStatus.has(tool.status) ? tool.status : unknown,
      outputSchemaVersion: tool.outputSchemaVersion ?? unknown,
      rulesetRevision: unknown,
      advisoryDatabaseRevision: unknown,
    })),
  };
}

function evidence(doc: AegisReportDocument, f: AegisFinding) {
  const installed = f.installedVersion && stable.test(f.installedVersion) ? f.installedVersion : undefined;
  const fixed = f.fixedVersion && stable.test(f.fixedVersion) ? f.fixedVersion : undefined;
  const rootAdvisory = f.tool === "trivy" && f.file === "package-lock.json" && advisory.test(f.ruleId);
  const corroborated = Boolean(rootAdvisory && installed && f.packageName && doc.coverage?.mode === "full" && doc.coverage.dirty === false &&
    doc.npmEvidence && doc.npmEvidence.revision === doc.coverage.commitSha && !doc.degraded.includes("trivy") && !doc.skipped.includes("trivy") &&
    doc.tools.some(t => t.name === "trivy" && t.status === "ok") &&
    doc.npmEvidence.packages.some(p => p.name === f.packageName && p.version === installed));
  return { rootAdvisory, installed, fixed, corroborated };
}

/** A repo-relative path safe to quote in Markdown: no `..`, no leading `/`, no markup characters. */
const safePath = /^(?!\/)(?!.*(?:^|\/)\.\.(?:\/|$))[A-Za-z0-9._@+\-/]{1,240}$/;
const safeRule = /^[A-Za-z0-9._@:+\-/]{1,160}$/;
const safeCwe = /^CWE-\d{1,6}$/;
const safePackage = /^(?:@[a-z0-9._-]{1,100}\/)?[a-z0-9._-]{1,120}$/i;

/** `file:line`, `file`, or undefined when the path is missing or unsafe to quote. */
function location(f: AegisFinding): string | undefined {
  if (!f.file || !safePath.test(f.file)) return undefined;
  return f.line != null && Number.isSafeInteger(f.line) && f.line > 0 ? `${f.file}:${f.line}` : f.file;
}

/**
 * Scanner prose reduced to plain words for a draft: links removed, anything
 * that looks like a token or key (20+ base64/hex-ish characters, or 12+
 * letters and digits mixed) redacted, quoted literals of 4+ characters
 * redacted, Markdown and control characters dropped, length capped. Findings
 * never carry the matched secret, but a third-party rule's message is not
 * Aegis's text, and a short password can be quoted in it.
 */
export function plainSummary(text: string, max = 160): string {
  // Placeholders first, then drop every character outside a plain-text set
  // (no brackets, parentheses or backticks, so no Markdown link or code can
  // survive), then put the markers back.
  const cleaned = text
    .replace(/\b(?:https?|ftp|file|data|javascript):\S*/gi, "\u0001")
    // A single quote that touches a word character is an apostrophe in prose
    // ("rule's"), not a quoted literal. Double quotes and backticks have no
    // such use, so they are matched plainly.
    .replace(/(?<![\p{L}\p{N}_])'[^'\n]{4,}'(?![\p{L}\p{N}_])/gu, "\u0002")
    .replace(/(["`])[^"`\n]{4,}\1/g, "\u0002")
    .replace(/«[^»\n]{4,}»|“[^”\n]{4,}”|‘[^’\n]{4,}’/g, "\u0002")
    .replace(/[A-Za-z0-9+/_=-]{20,}/g, "\u0002")
    .replace(/[A-Za-z0-9]{12,}/g, (t) => (/[A-Za-z]/.test(t) && /\d/.test(t) ? "\u0002" : t))
    .replace(/[^A-Za-z0-9 .,:;'/_+\-\u0001\u0002]/g, " ")
    .replace(/\s+/g, " ")
    .trim()
    .replace(/\u0001/g, "[link removed]")
    .replace(/\u0002/g, "[redacted]");
  return cleaned.length > max ? `${cleaned.slice(0, max - 1).trimEnd()}…` : cleaned;
}

/**
 * Tools whose message can quote the matched value or code: secret scanners,
 * and rule engines whose messages interpolate matched text (Semgrep, njsscan).
 */
const messageMayQuoteValue = new Set(["trufflehog", "gitleaks", "gitleaks-replacement", "custom-patterns", "semgrep", "njsscan"]);
/** Advisory ids of Trivy dependency findings (`CVE-…`, `GHSA-…`); other Trivy findings are misconfigurations. */
const advisoryId = /^(?:CVE-\d|GHSA-)/i;

/**
 * A Trivy misconfiguration finding: its message appends Trivy's instance
 * message, which names the resource and can quote configuration values.
 */
function trivyMisconfig(f: AegisFinding): boolean {
  const fromTrivy = f.tool === "trivy" || f.tools.includes("trivy");
  return fromTrivy && !advisoryId.test(f.ruleId) && !f.packageName && !f.installedVersion;
}
/** Hard-coded credentials (CWE-798) and passwords in files (CWE-259). */
const secretCwe = new Set(["CWE-798", "CWE-259"]);

/**
 * What a draft or triage entry may say about a finding: its scanner message,
 * except for secret-type findings and Semgrep/njsscan, where the rule id is
 * used instead so a short secret quoted in the message cannot leak.
 */
function summarySource(f: AegisFinding): string {
  const risky = f.cwe.some((c) => secretCwe.has(c)) || messageMayQuoteValue.has(f.tool) || f.tools.some((t) => messageMayQuoteValue.has(t)) || trivyMisconfig(f);
  return risky ? f.ruleId : f.title;
}

/** Why this entry sits where it does in triage, in one specific sentence. */
function triageReason(doc: AegisReportDocument, f: AegisFinding, e: ReturnType<typeof evidence>): string {
  const title = plainSummary(summarySource(f)) || (safeRule.test(f.ruleId) ? f.ruleId : "finding");
  const pkg = f.packageName && safePackage.test(f.packageName) ? f.packageName : undefined;
  if (f.likelyFalsePositive) return `Likely false positive: ${plainSummary(f.likelyFalsePositive, 300)}.`;
  if (e.rootAdvisory && e.corroborated) return `${f.ruleId} affects ${pkg ? `${pkg}@${e.installed}` : `version ${e.installed} of the package`}, which the tracked lockfile records at the scanned revision.`;
  if (e.rootAdvisory) return `${f.tool} reported ${f.ruleId}${pkg && e.installed ? ` for ${pkg}@${e.installed}` : ""}; the lockfile evidence is not bound to the scanned revision.`;
  if (f.context) return `${title}. On a ${f.context} path${f.originalSeverity ? `, so the rule's ${f.originalSeverity} severity is capped at ${f.severity}` : ""}.`;
  if (f.tools.length >= 2) return `${title}. Reported by ${f.tools.filter((t) => knownTools.has(t)).join(" and ")} (one issue, not independent evidence).`;
  void doc;
  return `${title}.`;
}

/**
 * Highest severity first, then confidence (high, medium, low), then
 * revision-bound evidence, then report order. Each entry names the rule, the
 * location and a specific reason. Selection for `note` uses the original
 * one-based report ordinal, not this rank.
 */
export function triage(doc: AegisReportDocument) {
  return doc.findings.map((f, i) => {
    const e = evidence(doc, f);
    const confidence = e.corroborated ? "high" : f.confidence ?? "medium";
    return {
      ordinal: i + 1,
      severity: f.severity,
      confidence,
      ruleId: safeRule.test(f.ruleId) ? f.ruleId : unknown,
      tool: knownTools.has(f.tool) ? f.tool : unknown,
      location: location(f) ?? unknown,
      ...(f.cwe.some((c) => safeCwe.test(c)) ? { cwe: f.cwe.filter((c) => safeCwe.test(c)) } : {}),
      reason: triageReason(doc, f, e),
      ...(f.likelyFalsePositive ? { likelyFalsePositive: true } : {}),
      evidence: e.corroborated ? "revision-bound lockfile and scanner" : "scanner report only",
      relevance: f.context === "test" || f.context === "example" ? f.context : "production reachability unknown",
      advisory: e.rootAdvisory ? f.ruleId : undefined,
      action: f.likelyFalsePositive
        ? "Confirm the false-positive reason in the private report; if it holds, no change is needed."
        : e.rootAdvisory && e.fixed ? `Review an update to the advisory's reported fixed version ${e.fixed}.` : "Inspect the selected finding in the private report and confirm it applies before proposing a change.",
      verify: e.rootAdvisory ? "Re-run Trivy on the committed lockfile, compare the saved runs, and run the application's tests." : "Re-run the relevant check on the same scope after the proposed change.",
    };
  }).sort((a, b) =>
    severityRank(a.severity) - severityRank(b.severity) ||
    confidenceRank(a.confidence) - confidenceRank(b.confidence) ||
    Number(b.evidence.startsWith("revision-bound")) - Number(a.evidence.startsWith("revision-bound")) ||
    a.ordinal - b.ordinal);
}

/**
 * A private-review Markdown draft for one finding: rule, severity, CWE,
 * location and an evidence summary. Only validated fields reach it: the rule
 * id, path and package must match strict character sets (otherwise they are
 * withheld), CWE ids must be `CWE-<n>`, and scanner prose goes through
 * {@link plainSummary} (links removed, token-like strings redacted, no
 * Markdown). No code snippets or matched values are ever included.
 */
export function maintainerDraft(doc: AegisReportDocument, ordinal: number): string | undefined {
  const f = doc.findings[ordinal - 1];
  if (!f) return;
  const e = evidence(doc, f);
  const rule = safeRule.test(f.ruleId) ? `\`${f.ruleId}\`` : "withheld (unexpected characters; see the private report)";
  const tools = f.tools.filter((t) => knownTools.has(t));
  const cwe = f.cwe.filter((c) => safeCwe.test(c));
  const where = location(f);
  const pkg = f.packageName && safePackage.test(f.packageName) ? f.packageName : undefined;
  const severity = `${f.severity}${f.originalSeverity && f.originalSeverity !== f.severity ? ` (the rule's ${f.originalSeverity}, capped on a ${f.context ?? "test"} path)` : ""}`;
  const scope = [
    `- Rule: ${rule}${tools.length ? ` (${tools.join(", ")})` : ""}`,
    `- Severity: ${severity}`,
    `- CWE: ${cwe.length ? cwe.join(", ") : "not recorded"}`,
    ...(e.rootAdvisory ? [`- Advisory: ${f.ruleId}`] : []),
    `- Location: ${where ? `\`${where}\`` : f.file ? "withheld (unexpected characters in the path; see the private report)" : "not recorded"}`,
    ...(pkg && e.installed ? [`- Package: \`${pkg}@${e.installed}\`${e.fixed ? `, first fixed in ${e.fixed}` : ""}`] : []),
    `- Confidence: ${e.corroborated ? "high" : f.confidence ?? "medium"}`,
  ].join("\n");
  const summary = plainSummary(summarySource(f));
  const observation = e.rootAdvisory && e.installed
    ? `The scanner reported version ${e.installed}.${e.corroborated ? " The tracked lockfile independently records that version." : " This report does not establish revision-bound lockfile evidence."}`
    : `${tools[0] ?? "A scanner"} reported${summary ? `: ${summary}.` : " a finding."}${where ? ` Location: \`${where}\`.` : ""}`;
  const caveat = f.likelyFalsePositive ? `\n\nAegis marks this as a likely false positive: ${plainSummary(f.likelyFalsePositive, 300)}. Confirm before sharing.` : "";
  const action = e.rootAdvisory && e.fixed ? `Review a dependency update to the reported fixed version ${e.fixed}.` : "Confirm the smallest applicable change before proposing it.";
  const check = e.rootAdvisory ? "Re-scan the committed lockfile, compare the saved runs, and run the application tests." : "Repeat the original check on the same scope and run regression tests.";
  return `# Maintainer draft — private review only\n\n${scope}\n\n## Evidence and impact\n\n${observation} Production reachability and deployment were not verified.${caveat}\n\n## Proposed change\n\n${action}\n\n## Verification\n\n${check}\n\nReview before sharing. Aegis did not send this draft.\n`;
}
