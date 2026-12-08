import crypto from "node:crypto";
import { isAbsolute, posix as posixPath, relative, sep } from "node:path";

import { severityRank, type AegisFinding, type NormalizedFinding } from "./findings.ts";

/** Lines this far apart (or closer) in the same file count as the same spot. */
export const DEDUPE_LINE_WINDOW = 2;

/**
 * Rewrites a file path to be relative to the scan root, with POSIX separators
 * and no `./` or `a/../` segments. Scanners disagree: Semgrep, TruffleHog,
 * Gitleaks and njsscan echo the absolute target, Trivy and the built-ins report
 * root-relative paths, and on some systems a tool reports the root's realpath
 * (`/private/tmp/...` for `/tmp/...`) — pass it as `realRoot`. The scan root
 * itself is `.`. A path outside the root is left absolute (intentionally) and normalised,
 * so it is never mistaken for a repo file — including a relative path that
 * would normalise to `../…`, which is rewritten as an absolute path. A
 * `..hidden` directory name is not treated as an escape. Parsers call this
 * *before* fingerprinting, so a fingerprint never depends on where the tree
 * is checked out.
 */
export function toRelativePath(file: string, root: string, realRoot?: string): string {
  if (isAbsolute(file)) {
    for (const base of realRoot && realRoot !== root ? [root, realRoot] : [root]) {
      const rel = relative(base, file);
      if (rel === "") return ".";
      const escapes = rel === ".." || rel.startsWith(".." + sep);
      if (!escapes && !isAbsolute(rel)) return rel.split(sep).join("/");
    }
    // Out-of-tree absolute paths stay absolute so they are never mistaken
    // for a file inside the repo, but they are still normalised
    // (`/repo/src/../../etc/passwd` → `/etc/passwd`).
    return posixPath.normalize(file.split(sep).join("/"));
  }
  const posix = file.split(sep).join("/");
  const normalized = posixPath.normalize(posix).replace(/^(?:\.\/)+/, "");
  if (normalized === "." || normalized === "") return ".";
  // A relative path that walks out of the root must not be emitted as
  // `../etc/passwd`. Resolve it against the root and leave it absolute.
  if (normalized === ".." || normalized.startsWith("../")) {
    return posixPath.resolve(root.split(sep).join("/"), normalized);
  }
  return normalized;
}

/** Applies {@link toRelativePath} to a finding's location (a no-op when already relative). */
export function relativizeFinding(finding: NormalizedFinding, root: string, realRoot?: string): NormalizedFinding {
  const file = finding.location?.file;
  if (!file) return finding;
  const rel = toRelativePath(file, root, realRoot);
  if (rel === file) return finding;
  return { ...finding, location: { ...finding.location!, file: rel } };
}

function lineOf(f: NormalizedFinding): number | undefined {
  return f.location?.startLine;
}

/**
 * True when two findings from different tools describe the same problem:
 * same file, lines within ±2, and then
 * - both carry a secret hash → the hashes match (same credential), else
 * - both carry CWE ids → they share at least one, else
 * - the rule ids match.
 * A finding without a file (rare) only matches an identical rule + package.
 */
export function isSameFinding(a: NormalizedFinding, b: NormalizedFinding): boolean {
  const fileA = a.location?.file;
  const fileB = b.location?.file;
  if (!fileA || !fileB) {
    return !fileA && !fileB && a.ruleId === b.ruleId && a.package === b.package;
  }
  if (fileA !== fileB) return false;

  const lineA = lineOf(a);
  const lineB = lineOf(b);
  if ((lineA == null) !== (lineB == null)) return false;
  if (lineA != null && lineB != null && Math.abs(lineA - lineB) > DEDUPE_LINE_WINDOW) return false;

  if (a.secretHash && b.secretHash) return a.secretHash === b.secretHash;

  const cweA = a.cwe ?? [];
  const cweB = b.cwe ?? [];
  if (cweA.length > 0 && cweB.length > 0) return cweA.some((id) => cweB.includes(id));

  if (lineA == null && a.package !== b.package) return false;
  return a.ruleId === b.ruleId;
}

function compareFindings(a: NormalizedFinding, b: NormalizedFinding): number {
  return (
    severityRank(a.severity) - severityRank(b.severity) ||
    (a.location?.file ?? "").localeCompare(b.location?.file ?? "") ||
    (lineOf(a) ?? 0) - (lineOf(b) ?? 0) ||
    a.scanner.localeCompare(b.scanner) ||
    a.ruleId.localeCompare(b.ruleId) ||
    (a.package ?? "").localeCompare(b.package ?? "") ||
    (a.fingerprint ?? "").localeCompare(b.fingerprint ?? "")
  );
}

function union(lists: (string[] | undefined)[]): string[] {
  const out: string[] = [];
  for (const list of lists) for (const v of list ?? []) if (!out.includes(v)) out.push(v);
  return out;
}

type Group = { members: NormalizedFinding[] };

/**
 * De-duplicates findings across tools. Input order does not matter: findings
 * are sorted (worst severity first, then file, line, tool, rule) and each one
 * joins the first group holding a matching finding from a *different* tool.
 * A group never holds two findings from the same tool, because a tool's own
 * output is already de-duplicated; an exact repeat (same tool, same
 * fingerprint) is dropped.
 *
 * The merged finding keeps the first (worst) member as primary, takes the
 * union of tools, CWE and OWASP ids, and the first fix text available.
 */
export function dedupeFindings(findings: NormalizedFinding[]): NormalizedFinding[] {
  const sorted = [...findings].sort(compareFindings);
  const groups: Group[] = [];
  const byFile = new Map<string, Group[]>();

  for (const finding of sorted) {
    const key = finding.location?.file ?? "";
    const candidates = byFile.get(key) ?? [];
    let joined = false;
    for (const group of candidates) {
      if (group.members.some((m) => m.scanner === finding.scanner && m.fingerprint && m.fingerprint === finding.fingerprint)) {
        joined = true; // exact repeat from the same tool
        break;
      }
      if (group.members.some((m) => m.scanner === finding.scanner)) continue;
      if (group.members.some((m) => isSameFinding(m, finding))) {
        group.members.push(finding);
        joined = true;
        break;
      }
    }
    if (!joined) {
      const group = { members: [finding] };
      groups.push(group);
      candidates.push(group);
      byFile.set(key, candidates);
    }
  }

  return groups.map(({ members }) => {
    const primary = members[0]!;
    const cwe = union(members.map((m) => m.cwe));
    const owasp = union(members.map((m) => m.owasp));
    const fix = members.find((m) => m.fix)?.fix;
    const tools = union(members.map((m) => m.tools ?? [m.scanner])).sort();
    const merged: NormalizedFinding = { ...primary, tools };
    // Likely-FP only when every tool's hit is: a second tool reporting the
    // same issue without that caveat (TruffleHog on a secret) outweighs it.
    const fp = members.every((m) => m.likelyFalsePositive) ? members.find((m) => m.likelyFalsePositive)?.likelyFalsePositive : undefined;
    if (fp) merged.likelyFalsePositive = fp;
    else delete merged.likelyFalsePositive;
    if (cwe.length > 0) merged.cwe = cwe;
    if (owasp.length > 0) merged.owasp = owasp;
    if (fix) merged.fix = fix;
    return merged;
  });
}

function fallbackFingerprint(f: NormalizedFinding): string {
  return crypto
    .createHash("sha256")
    .update([f.scanner, f.ruleId, f.location?.file ?? "", String(lineOf(f) ?? 0), f.package ?? ""].join(":"))
    .digest("hex")
    .slice(0, 12);
}

/** Public `aegis/v2` shape. Drops the in-memory secret hash. */
export function toAegisFinding(f: NormalizedFinding): AegisFinding {
  return {
    tool: f.scanner,
    ruleId: f.ruleId,
    title: f.message,
    severity: f.severity,
    ...(f.location?.file ? { file: f.location.file } : {}),
    ...(f.location?.startLine != null ? { line: f.location.startLine } : {}),
    cwe: f.cwe ?? [],
    owasp: f.owasp ?? [],
    ...(f.fix ? { fix: f.fix } : {}),
    fingerprint: f.fingerprint ?? fallbackFingerprint(f),
    tools: f.tools && f.tools.length > 0 ? f.tools : [f.scanner],
    ...(f.package ? { package: f.package } : {}),
    ...(f.packageName ? { packageName: f.packageName } : {}),
    ...(f.installedVersion ? { installedVersion: f.installedVersion } : {}),
    ...(f.fixedVersion ? { fixedVersion: f.fixedVersion } : {}),
    ...(f.context ? { context: f.context } : {}),
    ...(f.originalSeverity ? { originalSeverity: f.originalSeverity } : {}),
    ...(f.projectNote ? { projectNote: f.projectNote } : {}),
    ...(f.confidence ? { confidence: f.confidence } : {}),
    ...(f.likelyFalsePositive ? { likelyFalsePositive: f.likelyFalsePositive } : {}),
  };
}

/** Inverse of `toAegisFinding`, used to re-render a catalogued `report.json`. */
export function fromAegisFinding(a: AegisFinding): NormalizedFinding {
  return {
    scanner: a.tool as NormalizedFinding["scanner"],
    ruleId: a.ruleId,
    message: a.title,
    severity: a.severity,
    ...(a.file ? { location: { file: a.file, ...(a.line != null ? { startLine: a.line } : {}) } } : {}),
    ...(a.package ? { package: a.package } : {}),
    ...(a.packageName ? { packageName: a.packageName } : {}),
    ...(a.installedVersion ? { installedVersion: a.installedVersion } : {}),
    ...(a.fixedVersion ? { fixedVersion: a.fixedVersion } : {}),
    ...(a.context ? { context: a.context } : {}),
    ...(a.originalSeverity ? { originalSeverity: a.originalSeverity } : {}),
    ...(a.projectNote ? { projectNote: a.projectNote } : {}),
    ...(a.confidence ? { confidence: a.confidence } : {}),
    ...(a.likelyFalsePositive ? { likelyFalsePositive: a.likelyFalsePositive } : {}),
    fingerprint: a.fingerprint,
    ...(a.fix ? { fix: a.fix } : {}),
    ...(a.cwe.length > 0 ? { cwe: a.cwe } : {}),
    ...(a.owasp.length > 0 ? { owasp: a.owasp } : {}),
    tools: a.tools,
  };
}
