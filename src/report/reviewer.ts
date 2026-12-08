import type { AegisReportDocument } from "./document.ts";
import type { AegisFinding } from "../core/findings.ts";
import { severityRank } from "../core/findings.ts";

const advisory = /^(?:CVE-\d{4}-\d{4,12}|GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4})$/;
const stable = /^(?:0|[1-9]\d{0,9})\.(?:0|[1-9]\d{0,9})\.(?:0|[1-9]\d{0,9})$/;
const knownTools = new Set(["trivy", "semgrep", "trufflehog", "zizmor", "gitleaks", "njsscan", "gitleaks-replacement", "custom-patterns", "path-traversal", "hardcoded-ip", "weak-crypto", "network-exposure", "agent-config"]);
const knownStatus = new Set(["ok", "cached", "error", "timeout", "skipped"]);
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

/** Selection uses the original one-based report ordinal, not a mutable priority rank. */
export function triage(doc: AegisReportDocument) {
  return doc.findings.map((f, i) => {
    const e = evidence(doc, f);
    return {
      ordinal: i + 1,
      severity: f.severity,
      evidence: e.corroborated ? "revision-bound lockfile and scanner" : "scanner report only",
      relevance: f.context === "test" || f.context === "example" ? f.context : "production reachability unknown",
      advisory: e.rootAdvisory ? f.ruleId : undefined,
      action: e.rootAdvisory && e.fixed ? `Review an update to the advisory's reported fixed version ${e.fixed}.` : "Inspect the selected finding in the private report and confirm it applies before proposing a change.",
      verify: e.rootAdvisory ? "Re-run Trivy on the committed lockfile, compare the saved runs, and run the application's tests." : "Re-run the relevant check on the same scope after the proposed change.",
    };
  }).sort((a, b) => Number(b.evidence.startsWith("revision-bound")) - Number(a.evidence.startsWith("revision-bound")) || severityRank(b.severity) - severityRank(a.severity) || a.ordinal - b.ordinal);
}

export function maintainerDraft(doc: AegisReportDocument, ordinal: number): string | undefined {
  const f = doc.findings[ordinal - 1];
  if (!f) return;
  const e = evidence(doc, f);
  // No scanner prose, package strings, arbitrary paths, snippets, or links leave this renderer.
  const scope = e.rootAdvisory ? `- Advisory: ${f.ruleId}\n- Location: \`package-lock.json\`\n` : "- Location: fill in from the private report after review.\n";
  const observation = e.rootAdvisory && e.installed ? `The scanner reported version ${e.installed}.${e.corroborated ? " The tracked lockfile independently records that version." : " This report does not establish revision-bound lockfile evidence."}` : "A scanner reported a finding; its applicability needs review.";
  const action = e.rootAdvisory && e.fixed ? `Review a dependency update to the reported fixed version ${e.fixed}.` : "Confirm the smallest applicable change before proposing it.";
  const check = e.rootAdvisory ? "Re-scan the committed lockfile, compare the saved runs, and run the application tests." : "Repeat the original check on the same scope and run regression tests.";
  return `# Maintainer draft — private review only\n\n${scope}\n## Evidence and impact\n\n${observation} Production reachability and deployment were not verified.\n\n## Proposed change\n\n${action}\n\n## Verification\n\n${check}\n\nReview before sharing. Aegis did not send this draft.\n`;
}
