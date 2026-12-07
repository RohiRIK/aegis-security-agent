import type { ScanReport } from "./types.ts";

/** One row of the Coverage section: a label and plain text (callers escape it for their format). */
export type CoverageRow = { label: string; value: string };

function short(sha: string): string {
  return sha.slice(0, 12);
}

/**
 * The Coverage section shared by the HTML and Markdown reports: what was
 * scanned (whole tree or a diff, at which revision), what was left out and
 * why, and which tools ran. Empty for an older report without coverage data.
 */
export function coverageRows(report: ScanReport): CoverageRow[] {
  const cov = report.coverage;
  if (!cov) return [];
  const rows: CoverageRow[] = [];

  if (cov.mode === "diff") {
    const base = cov.baseRef ?? "?";
    const mb = cov.mergeBase ? ` (merge-base ${short(cov.mergeBase)})` : "";
    rows.push({
      label: "Mode",
      value: `diff — only files changed versus ${base}${mb}, plus uncommitted and untracked files: ${cov.changedFiles ?? 0} changed file(s). Unchanged files were not examined.`,
    });
  } else if (cov.fallbackReason) {
    rows.push({ label: "Mode", value: `full — --diff was requested but not possible (${cov.fallbackReason})` });
  } else {
    rows.push({ label: "Mode", value: "full — the whole target" });
  }

  rows.push({
    label: "Revision",
    value: cov.commitSha
      ? `${cov.commitSha}${cov.dirty ? " + uncommitted changes (working tree dirty)" : " (working tree clean)"}`
      : "not a git checkout (no revision)",
  });

  if (cov.builtinsRan === false) {
    rows.push({ label: "Built-in file coverage", value: "Not applicable: built-in rules did not run. External scanner file counts are not tracked here." });
  } else {
    const ex = cov.excluded;
    rows.push({ label: "Files read by built-in rules", value: String(cov.filesScanned) });
    rows.push({
      label: "Excluded by built-in rules",
      value: `${ex.ignoreRules} path(s) by ignore rules (exclude_paths, .aegisignore, .gitignore), ${ex.oversized} oversized, ${ex.binary} binary, ${ex.other} lockfile/minified/symlink`,
    });
  }
  rows.push({ label: "Tools run", value: cov.toolsRun.length > 0 ? cov.toolsRun.join(", ") : "none" });
  rows.push({
    label: "Tools skipped",
    value: cov.toolsSkipped.length > 0 ? cov.toolsSkipped.map((t) => `${t.name} (${t.reason})`).join("; ") : "none",
  });
  const version = cov.aegisVersion ?? report.toolVersion;
  if (version) rows.push({ label: "Aegis", value: version });
  return rows;
}
