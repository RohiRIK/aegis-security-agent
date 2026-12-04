import { releaseText, type ProfileEvidence } from "../core/project-profile.ts";
import type { ScanReport } from "./types.ts";

/** One row of the Project section: a label and plain text (callers escape it for their format). */
export type ProjectRow = { label: string; value: string };

function cite(evidence: ProfileEvidence[]): string {
  if (evidence.length === 0) return "";
  const shown = evidence.slice(0, 2).map((e) => `${e.file}${e.line != null ? `:${e.line}` : ""} \`${e.text}\``);
  const more = evidence.length > 2 ? ` (+${evidence.length - 2} more)` : "";
  return ` — ${shown.join("; ")}${more}`;
}

/**
 * The Project section shared by the HTML and Markdown reports: what the
 * project is, what it publishes and where, and what its files rule out, each
 * with the file and line it rests on. Empty for an older report without a
 * profile. When the files say nothing, it says so instead of guessing.
 */
export function projectRows(report: ScanReport): ProjectRow[] {
  const p = report.project;
  if (!p) return [];
  const rows: ProjectRow[] = [];
  if (p.kinds.length === 0) rows.push({ label: "What it is", value: "not identified from the files Aegis reads" });
  for (const k of p.kinds) rows.push({ label: "What it is", value: `${k.label}${cite(k.evidence)}` });
  if (p.ships.length === 0) rows.push({ label: "Publishes", value: "nothing Aegis recognizes in .github/workflows" });
  for (const s of p.ships) rows.push({ label: "Publishes", value: `${releaseText(s)}${cite(s.evidence)}` });
  for (const n of p.notShipped) rows.push({ label: "Does not publish", value: `${n.label}${cite(n.evidence)}` });
  rows.push({
    label: "Read from",
    value: "root manifests, Dockerfile and .github/workflows (with the scripts their steps run); release steps of other kinds are not listed",
  });
  return rows;
}
