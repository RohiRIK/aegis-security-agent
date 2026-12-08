import type { AegisReportDocument } from "./document.ts";
import type { AegisFinding } from "../core/findings.ts";

/**
 * What changed between two saved scans beyond npm fix evidence: which
 * findings are new, gone or unchanged, and whether the difference comes from
 * a different scanner set or target configuration rather than from the code.
 */
export type FindingDelta = {
  added: AegisFinding[];
  removed: AegisFinding[];
  unchanged: AegisFinding[];
  /** Tools that examined input in the later run only / the earlier run only. */
  scannersAdded: string[];
  scannersRemoved: string[];
  /** New findings that came only from scanners the earlier run did not run. */
  addedByNewScanners: number;
  /** Gone findings that came only from scanners the later run did not run. */
  removedByDroppedScanners: number;
  /** Set when the two runs read the target's own configuration differently. */
  targetConfigChanged?: { before: string; after: string };
};

/** Scanners that examined input: `toolsRun` from coverage, else every tool whose status is not skipped. */
export function scannersThatRan(doc: AegisReportDocument): Set<string> {
  const names = doc.coverage
    ? [...doc.coverage.toolsRun, ...(doc.coverage.toolsNothingToScan ?? []).map((t) => t.name)]
    : doc.tools.filter((t) => t.status !== "skipped").map((t) => t.name);
  return new Set(names);
}

function key(f: AegisFinding): string {
  return f.fingerprint || [f.tool, f.ruleId, f.file ?? "", String(f.line ?? 0), f.package ?? ""].join("\0");
}

export function findingDelta(before: AegisReportDocument, after: AegisReportDocument): FindingDelta {
  const a = new Map(before.findings.map((f) => [key(f), f]));
  const b = new Map(after.findings.map((f) => [key(f), f]));
  const ranA = scannersThatRan(before), ranB = scannersThatRan(after);
  const added = [...b].filter(([k]) => !a.has(k)).map(([, f]) => f);
  const removed = [...a].filter(([k]) => !b.has(k)).map(([, f]) => f);
  const unchanged = [...b].filter(([k]) => a.has(k)).map(([, f]) => f);
  const scannersAdded = [...ranB].filter((t) => !ranA.has(t)).sort();
  const scannersRemoved = [...ranA].filter((t) => !ranB.has(t)).sort();
  const onlyFrom = (f: AegisFinding, set: string[]) => (f.tools.length ? f.tools : [f.tool]).every((t) => set.includes(t));
  const tcA = before.coverage?.targetConfig, tcB = after.coverage?.targetConfig;
  return {
    added,
    removed,
    unchanged,
    scannersAdded,
    scannersRemoved,
    addedByNewScanners: added.filter((f) => onlyFrom(f, scannersAdded)).length,
    removedByDroppedScanners: removed.filter((f) => onlyFrom(f, scannersRemoved)).length,
    ...(tcA && tcB && tcA !== tcB ? { targetConfigChanged: { before: tcA, after: tcB } } : {}),
  };
}

function byTool(findings: AegisFinding[]): string {
  const counts = new Map<string, number>();
  for (const f of findings) counts.set(f.tool, (counts.get(f.tool) ?? 0) + 1);
  return [...counts].sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0])).map(([t, n]) => `${t} ${n}`).join(", ");
}

const safeName = (t: string) => (/^[a-z0-9-]{1,40}$/.test(t) ? t : "unknown");

/** Indented lines for the compare output. Tool names are re-validated; no paths or finding text are printed. */
export function describeDelta(d: FindingDelta): string[] {
  const lines = [
    `  findings: ${d.added.length} new, ${d.removed.length} gone, ${d.unchanged.length} unchanged${d.unchanged.length ? ` (${byTool(d.unchanged).split(", ").map((p) => p.replace(/^\S+/, (t) => safeName(t))).join(", ")})` : ""}`,
  ];
  if (d.scannersAdded.length || d.scannersRemoved.length) {
    const parts = [
      ...(d.scannersAdded.length ? [`added ${d.scannersAdded.map(safeName).join(", ")}`] : []),
      ...(d.scannersRemoved.length ? [`removed ${d.scannersRemoved.map(safeName).join(", ")}`] : []),
    ];
    lines.push(`  scanner set changed: ${parts.join("; ")}`);
    if (d.addedByNewScanners) lines.push(`  ${d.addedByNewScanners} of ${d.added.length} new finding(s) come only from added scanners: more coverage, not new issues in the code`);
    if (d.removedByDroppedScanners) lines.push(`  ${d.removedByDroppedScanners} of ${d.removed.length} gone finding(s) come only from scanners the later run did not run: less coverage, not fixes`);
  }
  if (d.targetConfigChanged) {
    lines.push(`  target configuration changed: ${d.targetConfigChanged.before} -> ${d.targetConfigChanged.after} (ignore rules and scanner settings may differ)`);
  }
  return lines;
}
