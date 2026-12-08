import { aegisHome } from "../report/catalog.ts";
import { readSavedEvidence, splitRunRef } from "../report/integrity.ts";
import { maintainerDraft, provenance, triage } from "../report/reviewer.ts";
import { writeStdout } from "../lib/ui.ts";

export const REVIEW_HELP = "Usage: aegis review <provenance|triage|note> <repo/date/run> [finding-number]\nProvenance and triage return structured JSON; note writes a private-review Markdown draft to stdout.";

export async function runReview(args: string[]): Promise<number> {
  const [mode, ref, rawOrdinal, ...rest] = args;
  const ordinal = rawOrdinal && /^[1-9]\d{0,8}$/.test(rawOrdinal) ? Number(rawOrdinal) : 0;
  if (!ref || !splitRunRef(ref) || rest.length || (mode === "note" ? !ordinal : rawOrdinal !== undefined || (mode !== "provenance" && mode !== "triage"))) {
    process.stderr.write(`${REVIEW_HELP}\n`);
    return 2;
  }
  const run = await readSavedEvidence(aegisHome(), ref);
  if (run.status !== "verified") {
    process.stderr.write(`[AEGIS] ${run.status}: ${run.reason}\n`);
    return 1;
  }
  if (mode === "note") {
    const draft = maintainerDraft(run.document, ordinal);
    if (!draft) { process.stderr.write("[AEGIS] Finding number not in the report.\n"); return 2; }
    await writeStdout(draft);
  } else {
    const result = mode === "provenance" ? provenance(run.document) : triage(run.document);
    await writeStdout(`${JSON.stringify({ run: ref, result }, null, 2)}\n`);
  }
  return 0;
}
