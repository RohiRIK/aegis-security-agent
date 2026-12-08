import type { AegisReportDocument } from "./document.ts";

export const npmLock = "package-lock.json";
const namePattern = /^(?:@[a-z0-9_.-]+\/)?[a-z0-9_.-]+$/;
const versionPattern = /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/;
const revisionPattern = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
const record = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const packageName = (x: unknown): x is string => typeof x === "string" && x.length <= 214 && namePattern.test(x);
const version = (x: unknown): x is string => typeof x === "string" && x.length <= 64 && versionPattern.test(x);
type Package = { name: string; version: string };
export type NpmEvidence = { revision: string; digest: string; packages: Package[] };

export function npmSnapshot(raw: unknown): Package[] | undefined {
  if (!record(raw) || raw.lockfileVersion !== 3 || !record(raw.packages) || !record(raw.packages[""])) return;
  const entries = Object.entries(raw.packages);
  if (entries.length > 20001) return;
  const packages: Package[] = [];
  for (const [path, pkg] of entries) {
    if (path === "") continue;
    const levels = path.split(/(?:^|\/)node_modules\//).slice(1);
    if (!path.startsWith("node_modules/") || !levels.length || !levels.every(packageName) ||
      !record(pkg) || pkg.link || !version(pkg.version)) return;
    const inferred = levels.at(-1)!;
    if (pkg.name !== undefined && pkg.name !== inferred) return; // Aliases/workspaces are out of scope.
    packages.push({ name: inferred, version: pkg.version });
  }
  return packages.sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
}

export function parseNpmEvidence(raw: unknown): NpmEvidence | undefined {
  if (!record(raw) || typeof raw.revision !== "string" || !revisionPattern.test(raw.revision) ||
      typeof raw.digest !== "string" || !/^[a-f0-9]{64}$/.test(raw.digest) ||
      !Array.isArray(raw.packages) || raw.packages.length > 20000) return;
  const packages: Package[] = [];
  for (const pkg of raw.packages) {
    if (!record(pkg) || !packageName(pkg.name) || !version(pkg.version)) return;
    packages.push({ name: pkg.name, version: pkg.version });
  }
  return { revision: raw.revision, digest: raw.digest, packages };
}

// Trivy must identify this exact lockfile as an npm language-package result.
export function trivyCoveredNpm(stdout: string): boolean {
  try {
    const value: unknown = JSON.parse(stdout);
    return record(value) && Array.isArray(value.Results) && value.Results.some(result => record(result) &&
      result.Class === "lang-pkgs" && result.Type === "npm" && result.Target === npmLock);
  } catch { return false; }
}

/**
 * True when a Trivy JSON report lists no targets at all: Trivy found no
 * lockfile with packages and no IaC file to check. A target with zero
 * vulnerabilities or misconfigurations is still listed, so this is not the
 * same as a clean result.
 */
export function trivyFoundNoTargets(stdout: string): boolean {
  try {
    const value: unknown = JSON.parse(stdout);
    if (!record(value)) return false;
    return value.Results === undefined || value.Results === null || (Array.isArray(value.Results) && value.Results.length === 0);
  } catch { return false; }
}

export function trivyOutputSchema(stdout: string): number | undefined {
  try {
    const value: unknown = JSON.parse(stdout);
    const v = record(value) ? value.SchemaVersion : undefined;
    return typeof v === "number" && Number.isSafeInteger(v) && v > 0 ? v : undefined;
  } catch { return undefined; }
}

const cleanNpm = (doc: AegisReportDocument) => doc.coverage?.mode === "full" && doc.coverage.dirty === false &&
  doc.npmEvidence !== undefined && doc.npmEvidence.revision === doc.coverage.commitSha && !doc.degraded.includes("trivy") && !doc.skipped.includes("trivy") &&
  doc.tools.filter(t => t.name === "trivy").length === 1 && doc.tools.some(t => t.name === "trivy" && t.status === "ok");
const hits = (doc: AegisReportDocument) => doc.findings.filter(f => f.tool === "trivy" && f.file === npmLock &&
  /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9-]+)$/.test(f.ruleId) && packageName(f.packageName));
export function npmAdvisoryKeys(doc: AegisReportDocument): string[] {
  return cleanNpm(doc) ? hits(doc).map(hit => `${hit.ruleId} ${hit.packageName}`) : [];
}

export function dependencyTransition(before: AegisReportDocument, after: AegisReportDocument) {
  if (!before.target || before.target !== after.target) return { kind: "Inconclusive", reason: "scan targets do not establish a shared local checkout" };
  if (!before.npmEvidence || !after.npmEvidence || !cleanNpm(before) || !cleanNpm(after)) {
    return { kind: "Inconclusive", reason: "both runs need clean, revision-bound evidence for the Trivy npm lockfile target" };
  }
  const earlier = hits(before);
  if (!earlier.length) return { kind: "Inconclusive", reason: "no matching earlier root npm advisory was recorded" };
  const later = hits(after);
  const same = (a: typeof earlier[number], b: typeof earlier[number]) => a.ruleId === b.ruleId && a.packageName === b.packageName;
  if (earlier.some(a => later.some(b => same(a, b)))) return { kind: "Still present", reason: "Trivy reports a matching advisory in the later lockfile" };
  const notes = [];
  for (const hit of earlier) {
    const old = before.npmEvidence.packages.filter(p => p.name === hit.packageName);
    const next = after.npmEvidence.packages.filter(p => p.name === hit.packageName);
    if (!version(hit.installedVersion) || !version(hit.fixedVersion) || hit.installedVersion === hit.fixedVersion ||
      !old.some(p => p.version === hit.installedVersion) || !next.length || next.some(p => p.version !== hit.fixedVersion) ||
      before.npmEvidence.revision === after.npmEvidence.revision || later.some(b => b.packageName === hit.packageName)) {
      return { kind: "Inconclusive", reason: "one or more advisories lack an exact fixed version across all later lockfile copies" };
    }
    notes.push(`${hit.ruleId} ${hit.packageName} ${hit.installedVersion} → ${hit.fixedVersion} (${next.length} later copies)`);
  }
  return { kind: "Fix evidence found", reason: `${[...new Set(notes)].join("; ")} in ${npmLock} (${before.npmEvidence.revision.slice(0, 12)} → ${after.npmEvidence.revision.slice(0, 12)}); deployment not checked` };
}
