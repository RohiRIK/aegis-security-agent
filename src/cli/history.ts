import { readdir } from "node:fs/promises";
import { join } from "node:path";
import { aegisHome } from "../report/catalog.ts";
import { isSegment, privateDirectory, readSavedEvidence, splitRunRef } from "../report/integrity.ts";
import { writeStdout } from "../lib/ui.ts";
import { createInterface } from "node:readline/promises";
import { dependencyTransition, npmAdvisoryKeys } from "../report/npm-evidence.ts";
import { describeDelta, findingDelta } from "../report/compare-findings.ts";

export const HISTORY_HELP = "Usage: aegis history [<catalog-repo>]";
export const COMPARE_HELP = "Usage: aegis compare [<repo/date/run> <repo/date/run> ...]\nWithout run IDs, use the interactive picker in a terminal.";

async function privateChildren(parent: string): Promise<string[]> {
  await privateDirectory(parent);
  return (await readdir(parent, { withFileTypes: true }))
    .filter(entry => entry.isDirectory() && isSegment(entry.name)).map(entry => entry.name).sort();
}

async function references(root: string, repo?: string): Promise<string[]> {
  const repos = await privateChildren(root).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return [];
    throw error;
  });
  const refs: string[] = [];
  for (const candidate of repos) {
    if (repo ? candidate !== repo : candidate === "bin") continue;
    for (const date of await privateChildren(join(root, candidate))) {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) continue;
      for (const id of await privateChildren(join(root, candidate, date))) {
        const ref = `${candidate}/${date}/${id}`;
        if (splitRunRef(ref)) refs.push(ref);
      }
    }
  }
  return refs;
}

export async function runHistory(args: string[]): Promise<number> {
  if (args.length > 1 || (args[0] !== undefined && !isSegment(args[0]))) {
    process.stderr.write(`${HISTORY_HELP}\n`);
    return 2;
  }
  const refs = await references(aegisHome(), args[0]);
  await writeStdout(refs.length ? `${refs.join("\n")}\n` : "No saved scans.\n");
  return 0;
}

function validCount(text: string): number {
  return /^\d+$/.test(text) && Number.isSafeInteger(Number(text)) ? Number(text) : 0;
}

function started(value?: string): number {
  return value && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value) ? Date.parse(value) : NaN;
}

async function pickRuns(root: string): Promise<string[]> {
  const ui = createInterface({ input: process.stdin, output: process.stderr });
  try {
    const repo = (await ui.question("Catalog repository: ")).trim();
    if (!isSegment(repo)) throw new Error("Invalid catalog repository");
    const available = await references(root, repo);
    const count = validCount((await ui.question("How many saved scans do you want to compare? [2] ")).trim() || "2");
    if (count < 2 || count > available.length) throw new Error(`Choose at least two of ${available.length} available saved scans`);
    for (const [i, ref] of available.entries()) process.stderr.write(`${i + 1}. ${ref}\n`);
    const picked = (await ui.question(`Enter ${count} distinct run numbers separated by spaces: `)).trim().split(/\s+/).map(validCount);
    if (picked.length !== count || new Set(picked).size !== count || picked.some(n => n < 1 || n > available.length)) {
      throw new Error("Invalid run selection");
    }
    return picked.map(n => available[n - 1]!);
  } finally { ui.close(); }
}

export async function runCompare(args: string[]): Promise<number> {
  const root = aegisHome();
  let refs = args;
  if (!args.length && process.stdin.isTTY && process.stderr.isTTY) refs = await pickRuns(root);
  const parts = refs.map(splitRunRef);
  if (refs.length < 2 || new Set(refs).size !== refs.length || parts.some(p => !p || p[0] !== parts[0]?.[0])) {
    process.stderr.write(`Select at least two distinct runs from one catalog repository.\n${COMPARE_HELP}\n`);
    return 2;
  }
  const runs: { ref: string; evidence: Awaited<ReturnType<typeof readSavedEvidence>> }[] = [];
  for (const ref of [...refs].sort()) runs.push({ ref, evidence: await readSavedEvidence(root, ref) });
  const stamp = (run: typeof runs[number]) => run.evidence.status === "verified" ? started(run.evidence.document.startedAt) : NaN;
  const dated = runs.every(run => Number.isFinite(stamp(run)));
  if (dated) runs.sort((a, b) => stamp(a) - stamp(b));
  const lines = [dated ? "Saved scan timeline (scan start order)" : "Saved scan timeline (catalog order; some timestamps unverified)"];
  for (const run of runs) lines.push(`${run.ref}  ${run.evidence.status}`);
  const fixed = new Set<string>();
  for (let i = 1; i < runs.length; i++) {
    const before = runs[i - 1]!, after = runs[i]!;
    let result = { kind: "Inconclusive", reason: "one or both reports lack verified integrity" };
    if (before.evidence.status === "verified" && after.evidence.status === "verified") {
      const a = before.evidence.document, b = after.evidence.document;
      result = started(a.startedAt) < started(b.startedAt)
        ? dependencyTransition(a, b) : { kind: "Inconclusive", reason: "scan start order is missing or ambiguous" };
      if (dated && a.target && a.target === b.target && started(a.startedAt) < started(b.startedAt)) {
        const returned = [...new Set(npmAdvisoryKeys(b).filter(id => fixed.delete(`${b.target}\0${id}`)))];
        if (returned.length) lines.push(`${after.ref}: Recurrence reported (${returned.join("; ")})`);
        if (result.kind === "Fix evidence found") for (const id of npmAdvisoryKeys(a)) fixed.add(`${a.target}\0${id}`);
      }
    }
    lines.push(`${before.ref} -> ${after.ref}: ${result.kind} (${result.reason})`);
    // npm fix evidence is only one view: also say what stayed, what is new
    // or gone, and whether a different scanner set explains the difference.
    if (before.evidence.status === "verified" && after.evidence.status === "verified") {
      lines.push(...describeDelta(findingDelta(before.evidence.document, after.evidence.document)));
    }
  }
  await writeStdout(`${lines.join("\n")}\n`);
  return 0;
}
