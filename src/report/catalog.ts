import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { lstat, mkdir, mkdtemp, readdir, rename, rm, rmdir, stat, writeFile } from "node:fs/promises";
import { randomUUID } from "node:crypto";
import { digest, privateDirectory, splitRunRef } from "./integrity.ts";
import { ensurePrivateDirectory } from "../lib/private-dir.ts";

function noteTightened(path: string, oldMode: string): void {
  process.stderr.write(`[AEGIS] Made the catalog directory ${path} private (mode ${oldMode} -> 0700).\n`);
}

/** Aegis catalog root: `~/.aegis`, overridable via AEGIS_HOME. */
export function aegisHome(): string {
  return process.env.AEGIS_HOME?.trim() || join(homedir(), ".aegis");
}

/** Sanitizes a repo identity into a filesystem-safe path segment. */
export function sanitizeRepoName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9._-]/g, "-").replace(/^-+|-+$/g, "");
  return cleaned.length > 0 ? cleaned : "repo";
}

/** Time-of-day run id (`HHMMSS`, UTC) so several scans on one day keep separate reports. */
export function newRunId(now: Date = new Date()): string {
  return now.toISOString().slice(11, 19).replace(/:/g, "");
}

export type CatalogArtifacts = {
  html: string;
  sarif: unknown;
  summary: unknown;
  /** Canonical `aegis/v2` document; `aegis report <run>` re-renders from it. */
  json?: unknown;
};

/**
 * Writes report.json (when given) / report.html / report.sarif / summary.json into
 * `<root>/<repo>/<date>/<runId>/` and returns the directory path.
 */
export async function writeReportCatalog(
  input: { repo: string; date: string; runId?: string; startedAt?: string },
  artifacts: CatalogArtifacts,
  opts?: { root?: string; onTightened?: (path: string, oldMode: string) => void },
): Promise<string> {
  const root = resolve(opts?.root ?? aegisHome());
  const repo = sanitizeRepoName(input.repo);
  const time = /^\d{4}-\d{2}-\d{2}T(\d{2}):(\d{2}):(\d{2})\.(\d{3})Z$/.exec(input.startedAt ?? new Date().toISOString());
  const runId = input.runId ?? `${time ? `${time[1]}${time[2]}${time[3]}-${time[4]}` : newRunId()}-${randomUUID()}`;
  const ref = `${repo}/${input.date}/${runId}`;
  if (!splitRunRef(ref)) throw new Error("Invalid catalog run reference");
  // Created at 0700 when missing; a folder made with a plain `mkdir` (0755)
  // that is empty, or holds only the tool directory `bin`, is tightened;
  // anything else that is not private is an error that names the folder and
  // the mode it needs.
  // Only the default catalog root holds the tool directory: with a custom root
  // or AEGIS_TOOLS_DIR, a `bin` entry there is not known to be Aegis's.
  const isDefaultRoot = root === resolve(aegisHome()) && !process.env.AEGIS_TOOLS_DIR?.trim();
  await ensurePrivateDirectory(root, { onTightened: opts?.onTightened ?? noteTightened, ...(isDefaultRoot ? { aegisOwnedEntries: ["bin"] } : {}) });
  const parent = join(root, repo, input.date);
  for (const dir of [join(root, repo), parent]) {
    await mkdir(dir, { mode: 0o700 }).catch((e: NodeJS.ErrnoException) => { if (e.code !== "EEXIST") throw e; });
    await privateDirectory(dir);
  }
  const report = artifacts.json === undefined ? undefined : Buffer.from(JSON.stringify(artifacts.json, null, 2));
  const files: [string, string | Buffer][] = [
    ["report.html", artifacts.html],
    ["report.sarif", JSON.stringify(artifacts.sarif, null, 2)],
    ["summary.json", JSON.stringify(artifacts.summary, null, 2)],
  ];
  if (report) files.push(["report.json", report], ["metadata.json", JSON.stringify({ version: 1, ref, digest: digest(report) })]);
  const dest = join(parent, runId);
  const claim = join(parent, `.claim-${runId}`);
  await mkdir(claim, { mode: 0o700 });
  let stage: string | undefined;
  try {
    await lstat(dest).then(() => { throw new Error("Catalog run already exists"); }, (e: NodeJS.ErrnoException) => { if (e.code !== "ENOENT") throw e; });
    stage = await mkdtemp(join(parent, ".stage-"));
    for (const [name, contents] of files) await writeFile(join(stage, name), contents, { mode: 0o600, flag: "wx" });
    await rename(stage, dest);
    stage = undefined;
    return dest;
  } finally {
    if (stage) await rm(stage, { recursive: true, force: true });
    await rmdir(claim);
  }
}

async function isDir(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}

async function sortedSubdirs(path: string): Promise<string[]> {
  try {
    const entries = await readdir(path, { withFileTypes: true });
    return entries.filter((e) => e.isDirectory() && !e.name.startsWith(".")).map((e) => e.name).sort();
  } catch {
    return [];
  }
}

/** Newest `<date>/<runId>` under one repo directory, or null. */
async function latestRunInRepo(repoDir: string): Promise<{ dir: string; key: string } | null> {
  const dates = await sortedSubdirs(repoDir);
  for (let i = dates.length - 1; i >= 0; i--) {
    const runs = await sortedSubdirs(join(repoDir, dates[i]!));
    if (runs.length > 0) {
      const runId = runs[runs.length - 1]!;
      return { dir: join(repoDir, dates[i]!, runId), key: `${dates[i]}/${runId}` };
    }
  }
  return null;
}

/**
 * Resolves the `<run>` argument of `aegis report` to a catalog run directory.
 * Accepts, in order:
 * - a path to a run directory or to a `report.json` file;
 * - `latest`: the newest run across all repos;
 * - `<repo>`: that repo's newest run;
 * - `<repo>/<date>`: the newest run on that UTC date;
 * - `<repo>/<date>/<runId>`.
 * Returns the run directory, or null when nothing matches.
 */
export async function resolveCatalogRun(spec: string, opts?: { root?: string; cwd?: string }): Promise<string | null> {
  const root = opts?.root ?? aegisHome();
  const asPath = isAbsolute(spec) ? spec : resolve(opts?.cwd ?? process.cwd(), spec);
  if (spec.endsWith(".json") && (await Bun.file(asPath).exists())) return dirname(asPath);
  if ((spec.includes("/") || spec.startsWith(".")) && (await isDir(asPath)) && (await Bun.file(join(asPath, "report.json")).exists())) {
    return asPath;
  }

  if (spec === "latest") {
    let best: { dir: string; key: string } | null = null;
    for (const repo of await sortedSubdirs(root)) {
      if (repo === "bin") continue;
      const run = await latestRunInRepo(join(root, repo));
      if (run && (!best || run.key > best.key)) best = run;
    }
    return best?.dir ?? null;
  }

  const parts = spec.split("/").filter(Boolean);
  if (parts.length === 0 || parts.some((p) => p === ".." || p === ".")) return null;
  const [repo, date, runId] = [sanitizeRepoName(parts[0]!), parts[1], parts[2]];
  const repoDir = join(root, repo);
  if (!(await isDir(repoDir))) return null;
  if (!date) return (await latestRunInRepo(repoDir))?.dir ?? null;
  if (!runId) {
    const runs = await sortedSubdirs(join(repoDir, date));
    return runs.length > 0 ? join(repoDir, date, runs[runs.length - 1]!) : null;
  }
  const dir = join(repoDir, date, runId);
  return (await isDir(dir)) ? dir : null;
}
