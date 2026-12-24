import { extname, join, resolve } from "node:path";
import { chmod, mkdtemp, readdir, rm, stat, writeFile } from "node:fs/promises";
import { realpath } from "node:fs/promises";
import { tmpdir } from "node:os";

import { emptySelection, type ScannerSelection } from "../core/rules-config.ts";
import { DIFF_SKIP_PREFIX } from "../core/diff-scan.ts";
import { stripControls } from "../lib/terminal.ts";
import { findLegacyInstallFiles, legacyInstallNotice } from "../core/legacy-install.ts";
import { ALL_SCAN_TOOLS, EXTERNAL_TOOLS, scanDirectory } from "../core/orchestrator.ts";
import { SCAN_ERROR_EXIT_CODE, USAGE_EXIT_CODE } from "../core/severity.ts";
import { isSafeRef, runGit } from "../lib/git.ts";
import { installScanSignalHandlers, interruptedExitCode, onScanInterrupt, runTrackedCommandCapture } from "../lib/scanner.ts";
import { writeStdout } from "../lib/ui.ts";
import { findingsToSarif } from "../sarif/builder.ts";
import { renderReportHtml } from "../report/html.ts";
import { renderReportMarkdown } from "../report/markdown.ts";
import { buildReportDocument, buildSummary } from "../report/document.ts";
import { expandEqualsFlags } from "./args.ts";
import { writeReportCatalog } from "../report/catalog.ts";
import type { ScanReport } from "../report/types.ts";

export type ScanFlags = {
  target: string;
  out?: string;
  noCatalog: boolean;
  json: boolean;
  branch?: string;
  subpath?: string;
  allowUntrusted: boolean;
  maxRepoSizeMb: number;
  selection?: ScannerSelection;
  /** Per-tool timeout in seconds (`--timeout`). */
  timeoutSec?: number;
  /** Exit 3 when any tool timed out or crashed (`--strict-tools`). */
  strictTools?: boolean;
  /** Opt in to TruffleHog live verification (`--verify-secrets`). */
  verifySecrets?: boolean;
  /** Ignore the target's own `aegis-rules.json`, `.aegisignore` and `.gitignore` (`--ignore-target-config`). */
  ignoreTargetConfig?: boolean;
  /** Print the summary (counts, tool status, catalog path) as JSON on stdout (`--summary`). */
  summary?: boolean;
  /**
   * Diff mode (`--diff` / `--diff=<ref>`): scan only files changed versus a
   * base ref. `base` is undefined for the default (merge-base with the
   * default branch).
   */
  diff?: { base?: string };
  /** Problems found while parsing; `runScan` exits 2 when any are present. */
  usageErrors?: string[];
};

/**
 * Upper bound for `--timeout` (24 h). A larger value is clamped: timer delays
 * above 2^31-1 ms overflow and fire immediately, which would kill every tool
 * at once instead of never.
 */
export const MAX_TIMEOUT_SEC = 86_400;

/** Default cap on cloned repo size (MB) to bound disk/scan time. */
export const DEFAULT_MAX_REPO_SIZE_MB = 2048;

export function parseScanFlags(rawArgs: string[]): ScanFlags {
  // `--diff` takes its base only as `--diff=<ref>`: a separate word after a bare
  // `--diff` is the target (`aegis scan --diff ./app`), as for any positional.
  // The `=` form is rewritten to an internal flag before `--x=y` is split.
  const args = expandEqualsFlags(
    rawArgs.flatMap((arg) => (arg.startsWith("--diff=") ? [DIFF_BASE_FLAG, arg.slice("--diff=".length)] : [arg])),
  );
  let diff: { base?: string } | undefined;
  let target: string | undefined;
  let out: string | undefined;
  let noCatalog = false;
  let json = false;
  let summary = false;
  let branch: string | undefined;
  let subpath: string | undefined;
  let allowUntrusted = false;
  let maxRepoSizeMb = DEFAULT_MAX_REPO_SIZE_MB;
  let timeoutSec: number | undefined;
  let strictTools = false;
  let verifySecrets = false;
  let ignoreTargetConfig = false;
  const usageErrors: string[] = [];
  const selection = emptySelection();

  const takeList = (value: string | undefined): string[] =>
    (value ?? "").split(",").map((s) => s.trim()).filter((s) => s.length > 0);

  const checkNames = (flag: string, names: string[]): string[] => {
    for (const name of names) {
      if (!ALL_SCAN_TOOLS.includes(name)) {
        usageErrors.push(`${flag}: unknown scanner "${name}" (known: ${ALL_SCAN_TOOLS.join(", ")})`);
      }
    }
    return names;
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const needValue = (): string | undefined => {
      const next = args[i + 1];
      if (next === undefined) {
        usageErrors.push(`${arg} needs a value`);
        return undefined;
      }
      i++;
      return next;
    };

    if (arg === "--target" || arg === "-t") {
      const next = needValue();
      if (next !== undefined) target = next;
    } else if (arg === "--out" || arg === "-o") {
      const next = needValue();
      if (next !== undefined) out = next;
    } else if (arg === "--branch") {
      const next = needValue();
      if (next !== undefined) branch = next;
    } else if (arg === "--subpath") {
      const next = needValue();
      if (next !== undefined) subpath = next;
    } else if (arg === "--allow-untrusted") {
      allowUntrusted = true;
    } else if (arg === "--max-repo-size-mb") {
      const next = needValue();
      const parsed = next !== undefined ? Number.parseInt(next, 10) : NaN;
      if (Number.isFinite(parsed) && parsed > 0) maxRepoSizeMb = parsed;
      else if (next !== undefined) usageErrors.push(`--max-repo-size-mb must be a positive integer, got "${next}"`);
    } else if (arg === "--timeout") {
      const next = needValue();
      const parsed = next !== undefined ? Number(next) : NaN;
      if (Number.isFinite(parsed) && parsed > 0) timeoutSec = Math.min(parsed, MAX_TIMEOUT_SEC);
      else if (next !== undefined) usageErrors.push(`--timeout must be a positive number of seconds, got "${next}"`);
    } else if (arg === "--scanners") {
      const next = needValue();
      if (next !== undefined) selection.only.push(...checkNames(arg, takeList(next)));
    } else if (arg === "--scanner-disable") {
      const next = needValue();
      if (next !== undefined) selection.disabled.push(...checkNames(arg, takeList(next)));
    } else if (arg === "--scanner-enable-all") {
      selection.enableAll = true;
    } else if (arg === "--strict-tools") {
      strictTools = true;
    } else if (arg === "--verify-secrets") {
      verifySecrets = true;
    } else if (arg === "--ignore-target-config") {
      ignoreTargetConfig = true;
    } else if (arg === "--diff") {
      diff = diff ?? {};
    } else if (arg === DIFF_BASE_FLAG) {
      const next = needValue();
      if (next !== undefined && isSafeRef(next)) diff = { base: next };
      else if (next !== undefined) usageErrors.push(`--diff=<ref> needs a git ref that does not start with "-", got "${next}"`);
    } else if (arg === "--no-catalog") {
      noCatalog = true;
    } else if (arg === "--json") {
      json = true;
    } else if (arg === "--summary") {
      summary = true;
    } else if (arg.startsWith("-")) {
      usageErrors.push(`Unknown flag: ${arg}`);
    } else if (target === undefined) {
      target = arg;
    } else {
      usageErrors.push(`Unexpected argument: ${arg} (target is already ${target})`);
    }
  }

  if (json && summary) usageErrors.push("--json and --summary both print to stdout; pick one");

  return {
    target: target ?? ".",
    out,
    noCatalog,
    json,
    summary,
    branch,
    subpath,
    allowUntrusted,
    maxRepoSizeMb,
    selection,
    ...(timeoutSec !== undefined ? { timeoutSec } : {}),
    strictTools,
    verifySecrets,
    ignoreTargetConfig,
    ...(diff ? { diff } : {}),
    usageErrors,
  };
}

/** Internal spelling of `--diff=<ref>` while flags are parsed; never typed by a user. */
const DIFF_BASE_FLAG = "\0diff-base";

export async function getPackageVersion(): Promise<string> {
  try {
    const pkg = (await Bun.file(new URL("../../package.json", import.meta.url)).json()) as { version: string };
    return pkg.version;
  } catch {
    return "unknown";
  }
}

/** Format for `--out`, from the file extension. Anything unrecognised is HTML. */
export function outFormat(path: string): "html" | "md" | "sarif" | "json" {
  switch (extname(path).toLowerCase()) {
    case ".md":
    case ".markdown":
      return "md";
    case ".sarif":
      return "sarif";
    case ".json":
      return "json";
    default:
      return "html";
  }
}

/**
 * Writes a report file readable only by the current user. Reports describe
 * where a repo's weaknesses are, and the catalog already uses 0600; `--out`
 * must not be looser. `chmod` also tightens a file that already existed.
 */
export async function writePrivateFile(path: string, body: string): Promise<void> {
  await writeFile(path, body, { mode: 0o600 });
  await chmod(path, 0o600);
}

/**
 * Warning for a scan where no external tool ran (none installed, or none
 * selected): the result is then built-in pattern checks only, which is much
 * thinner than a full scan and easy to mistake for a clean one.
 */
export function noExternalScannerWarning(report: ScanReport): string | null {
  const external = report.scanners.filter((s) => (EXTERNAL_TOOLS as readonly string[]).includes(s.name));
  if (external.some((s) => s.status === "ok" || s.status === "nothing-to-scan" || s.status === "timeout" || s.status === "error")) {
    return null;
  }
  const notInstalled = external.filter((s) => s.installHint).map((s) => s.name);
  const diffSkipped = external.some((s) => s.status === "skipped" && s.detail?.startsWith(DIFF_SKIP_PREFIX));
  const why =
    notInstalled.length === external.length
      ? "none are installed (run `aegis tools install`)"
      : diffSkipped
        ? "diff mode had nothing for them to scan (see the report's Coverage section)"
      : notInstalled.length === 0
        ? "none were selected (see --scanners / --scanner-disable / aegis-rules.json)"
        : "the rest were not selected";
  return `WARNING: no external scanner ran — ${why}. Only the built-in pattern checks were applied, so the absence of findings is weak evidence.`;
}

/** One line that names every scanner behind this Aegis version, with one command that updates them. */
export function behindToolsWarning(report: ScanReport): string | null {
  const behind = report.behindTools ?? [];
  if (behind.length === 0) return null;
  const list = behind.map((t) => `${t.name} ${t.installed} (needs ${t.required})`).join(", ");
  const command = behind.length === 1 ? `aegis tools install ${behind[0]!.name}` : "aegis tools install";
  return `WARNING: scanners behind this version of Aegis: ${list}. Update with: ${command}`;
}

/** Prints to stderr with control characters removed: names and tool messages come from the scanned repo. */
const printErr = (text: string) => process.stderr.write(stripControls(text));

function printSummary(report: ScanReport, catalogPath: string | null): void {
  const { counts } = report;
  const dedupe =
    report.rawFindingCount != null && report.rawFindingCount !== report.findings.length
      ? ` (${report.rawFindingCount} before de-dup)`
      : "";
  printErr(
    `[AEGIS] Scan complete — ${report.repo} (${report.commit}) ${report.findings.length} findings${dedupe} ` +
      `C:${counts.critical} H:${counts.high} M:${counts.medium} L:${counts.low} I:${counts.info}` +
      `${report.degraded.length > 0 ? ` | DEGRADED: ${report.degraded.join(",")}` : ""}\n`,
  );
  for (const s of report.scanners) {
    if (s.status === "timeout" || s.status === "error") {
      printErr(`[AEGIS]   ${s.name}: ${s.status}${s.error ? ` — ${s.error}` : ""}\n`);
    } else if (s.warning) {
      printErr(`[AEGIS]   ${s.name}: ${s.status}, warning — ${s.warning}\n`);
    } else if (s.status === "skipped" && s.installHint) {
      printErr(`[AEGIS]   ${s.name}: skipped (not installed) — ${s.installHint}\n`);
    } else if (s.status === "nothing-to-scan") {
      printErr(`[AEGIS]   ${s.name}: ${s.detail ?? "nothing to scan"}\n`);
    }
  }
  if (catalogPath) {
    printErr(`[AEGIS] Report cataloged at ${catalogPath}\n`);
  }
}

type ResolvedTarget = {
  dir: string;
  repoName?: string;
  tempCloneDir: string | null;
  error?: string;
  /** Unregister the temp-clone signal cleanup; set when a clone dir still exists. */
  unregisterCleanup?: () => void;
};

/** True for http(s)/ssh/git URLs, false for local filesystem paths.
 *  `file://` URLs and local repository paths are deliberately *not* git URLs:
 *  the clone runs with `protocol.file.allow=never` (see `lib/git.ts`), so a local
 *  path or `file://` source would be refused anyway; a local checkout is scanned
 *  in place as a path, not cloned.
 *  Rejects shell metacharacters to prevent injection even if caller bypasses
 *  the argument-array spawn (defense-in-depth). */
export function isGitUrl(target: string): boolean {
  // Screen shell metacharacters before URL parsing.
  if (/[;&|`$\\!]/.test(target)) return false;
  return /^(https?|git|ssh):\/\//.test(target) || /^git@[^:]+:.+/.test(target);
}

/** Derives a catalog-safe repo identity from a git URL (strips scheme, .git, trailing slashes). */
export function repoNameFromUrl(url: string): string {
  let s = url.trim();
  s = s.replace(/^[a-z]+:\/\//i, ""); // strip scheme
  s = s.replace(/^[^@/]+@/, ""); // strip user@
  s = s.replace(/:/, "/"); // scp-style git@host:org/repo → host/org/repo
  const parts = s.split("/").filter(Boolean);
  const last = parts[parts.length - 1] ?? "repo";
  return last.replace(/\.git$/i, "") || "repo";
}

/**
 * Resolves the scan target to a concrete directory.
 * - Local path → used in place.
 * - Git URL → requires --allow-untrusted (untrusted code on host); shallow-cloned
 *   (depth 1) into a 0700 temp dir; optional --branch and --subpath (confined to
 *   the clone root); size-guarded by --max-repo-size-mb.
 * Returns the dir to scan plus temp-clone cleanup info.
 */
export async function resolveScanTarget(flags: ScanFlags): Promise<ResolvedTarget> {
  const { target } = flags;

  if (!isGitUrl(target)) {
    // Local path. Canonicalize the target root via realpath so a symlinked
    // target directory is resolved to its real location before scanners run
    // (they follow the top-level path). --subpath may scope within it (confined
    // below, which independently realpaths symlinks under the root).
    const base = await realpath(resolve(target)).catch(() => resolve(target));
    const dir = await confineSubpath(base, flags.subpath);
    if (!dir) {
      return { dir: base, tempCloneDir: null, error: `--subpath escapes target root: ${flags.subpath}` };
    }
    return { dir, tempCloneDir: null };
  }

  // Git URL — untrusted code path.
  if (!flags.allowUntrusted) {
    return {
      dir: target,
      tempCloneDir: null,
      error:
        `Refusing to scan untrusted remote repo without --allow-untrusted: ${target}\n` +
        `  Cloning runs scanner tools over attacker-controlled files on this host. ` +
        `Re-run with --allow-untrusted to accept the risk.`,
    };
  }

  await cleanupStaleClones();
  const cloneRoot = await mkdtemp(join(tmpdir(), "aegis-clone-"));
  await chmod(cloneRoot, 0o700);
  // Register before `git clone` so a SIGINT/SIGTERM during the clone still
  // removes the temp dir. The handler calls process.exit, so the `finally`
  // in runScan would not run.
  const unregisterCleanup = onScanInterrupt(() =>
    rm(cloneRoot, { recursive: true, force: true }).then(() => {}),
  );
  const fail = async (error: string): Promise<ResolvedTarget> => {
    unregisterCleanup();
    await rm(cloneRoot, { recursive: true, force: true }).catch(() => {});
    return { dir: target, tempCloneDir: null, error };
  };

  const repoName = repoNameFromUrl(target);
  const cloneArgs = ["clone", "--depth", "1", "--quiet"];
  if (flags.branch) {
    cloneArgs.push("--branch", flags.branch, "--single-branch");
  }
  cloneArgs.push(target, cloneRoot);

  try {
    const clone = await runGit(cloneArgs, { clone: true });
    if (clone.exitCode !== 0) {
      return fail(`git clone failed (exit ${clone.exitCode}): ${clone.stderr.trim() || "unknown error"}`);
    }

    // Size guard — post-clone disk usage, before scanning.
    const sizeMb = await dirSizeMb(cloneRoot);
    if (sizeMb > flags.maxRepoSizeMb) {
      return fail(`Repo exceeds size guard: ${sizeMb}MB > ${flags.maxRepoSizeMb}MB (--max-repo-size-mb to raise)`);
    }

    const dir = await confineSubpath(cloneRoot, flags.subpath);
    if (!dir) {
      return fail(`--subpath escapes clone root: ${flags.subpath}`);
    }

    // Catalog identity: repo name (+ subpath slug when scoped).
    const catalogName = flags.subpath
      ? `${repoName}-${flags.subpath.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "")}`
      : repoName;

    return { dir, repoName: catalogName, tempCloneDir: cloneRoot, unregisterCleanup };
  } catch (error) {
    unregisterCleanup();
    await rm(cloneRoot, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

/** Resolves subpath under root and rejects escapes (path traversal). Returns null on escape.
 *  Uses realpath to defeat symlink-based escapes — resolving links before the
 *  confinement check ensures no symlink inside the root can point outside it. */
async function confineSubpath(root: string, subpath?: string): Promise<string | null> {
  if (!subpath) return root;
  // Resolve symlinks on the root (always a real directory we hold).
  const realRoot = await realpath(root).catch(() => root);
  const candidate = resolve(realRoot, subpath);
  // Resolve symlinks on the candidate. If it doesn't exist (ENOENT) or is a
  // broken symlink → allow it; the scanner will fail cleanly later on a
  // nonexistent target. If it DOES exist, verify it's still under realRoot.
  let target: string;
  try { target = await realpath(candidate); } catch { return candidate; }
  const rootWithSep = realRoot.endsWith("/") ? realRoot : realRoot + "/";
  return target === realRoot || target.startsWith(rootWithSep) ? target : null;
}

/** Directory size in whole MB (du -sm), 0 on error. */
async function dirSizeMb(dir: string): Promise<number> {
  const res = await runTrackedCommandCapture(["du", "-sm", dir]);
  if (res.exitCode !== 0) return 0;
  const mb = Number.parseInt(res.stdout.trim().split(/\s+/)[0] ?? "0", 10);
  return Number.isFinite(mb) ? mb : 0;
}

/** Removes stale clone temp dirs (>24h) left by interrupted runs. */
export async function cleanupStaleClones(maxAgeMs = 24 * 60 * 60 * 1000): Promise<number> {
  let removed = 0;
  try {
    const entries = await readdir(tmpdir(), { withFileTypes: true });
    const now = Date.now();
    for (const e of entries) {
      if (!e.isDirectory() || !e.name.startsWith("aegis-clone-")) continue;
      const full = join(tmpdir(), e.name);
      try {
        const s = await stat(full);
        if (now - s.mtimeMs > maxAgeMs) {
          await rm(full, { recursive: true, force: true });
          removed++;
        }
      } catch { /* ignore per-entry errors */ }
    }
  } catch { /* tmpdir unreadable — nothing to do */ }
  return removed;
}

export async function runScan(flags: ScanFlags): Promise<number> {
  if (flags.usageErrors && flags.usageErrors.length > 0) {
    for (const e of flags.usageErrors) process.stderr.write(`[AEGIS] ${e}\n`);
    process.stderr.write(`[AEGIS] Run aegis scan --help for usage.\n`);
    return USAGE_EXIT_CODE;
  }

  // Ctrl-C / SIGTERM must not leave tool process groups (Semgrep workers) or a temp clone behind.
  installScanSignalHandlers();
  let tempCloneDir: string | null = null;
  let unregisterCleanup: (() => void) | undefined;
  try {
    const resolved = await resolveScanTarget(flags);
    if (resolved.error) {
      // An interrupt kills the clone, which then "fails" with exit 143 / 130:
      // that is the signal, not a clone error, so say nothing more about it.
      const signalCode = interruptedExitCode();
      if (signalCode !== undefined) return signalCode;
      process.stderr.write(`[AEGIS] ${resolved.error}\n`);
      return SCAN_ERROR_EXIT_CODE;
    }
    tempCloneDir = resolved.tempCloneDir;
    unregisterCleanup = resolved.unregisterCleanup;
    const dir = resolved.dir;
    if (!(await isDirectory(dir))) {
      process.stderr.write(`[AEGIS] Scan target is not a directory: ${dir}\n`);
      return SCAN_ERROR_EXIT_CODE;
    }

    if (flags.verifySecrets) {
      process.stderr.write(
        "[AEGIS] --verify-secrets: TruffleHog will send candidate secrets to their providers to check them.\n",
      );
    }

    // A remote target is a depth-1 clone: there is no history to diff against.
    const diff = flags.diff && resolved.tempCloneDir !== null ? undefined : flags.diff;
    if (flags.diff && !diff) {
      process.stderr.write("[AEGIS] WARNING: --diff ignored for a git URL (shallow clone, no history); scanning the whole tree.\n");
    }

    const report = await scanDirectory(dir, {
      selection: flags.selection,
      // A remote clone's own rules file is attacker-controlled; only a local
      // target the operator pointed at is trusted to configure the scan.
      // `--ignore-target-config` opts a local target out as well. This gates
      // both `aegis-rules.json` and `.aegisignore`.
      trustTargetConfig: resolved.tempCloneDir === null && !flags.ignoreTargetConfig,
      // Recorded in the report's coverage, so a later compare can tell why.
      ...(resolved.tempCloneDir !== null ? { targetConfigIgnoredBy: "remote" as const } : flags.ignoreTargetConfig ? { targetConfigIgnoredBy: "flag" as const } : {}),
      ...(flags.timeoutSec !== undefined ? { timeoutMs: Math.max(1, Math.round(flags.timeoutSec * 1000)) } : {}),
      verifySecrets: flags.verifySecrets ?? false,
      ...(diff ? { diff } : {}),
    });
    const cov = report.coverage;
    if (cov?.mode === "diff") {
      process.stderr.write(
        `[AEGIS] Diff mode: ${cov.changedFiles ?? 0} changed file(s) versus ${cov.baseRef} (merge-base ${cov.mergeBase?.slice(0, 12)}); unchanged files were not scanned.\n`,
      );
    } else if (cov?.fallbackReason) {
      process.stderr.write(`[AEGIS] WARNING: --diff not possible (${cov.fallbackReason}); scanning the whole tree instead.\n`);
    }
    // Prefer the git-derived repo identity (org/repo or repo name) for the catalog.
    if (resolved.repoName) {
      report.repo = resolved.repoName;
    }
    const version = await getPackageVersion();
    report.toolVersion = version;
    const doc = buildReportDocument(report, version);
    const sarif = findingsToSarif(report.findings, version, {
      tools: report.scanners,
      ...(report.startedAt ? { startTimeUtc: report.startedAt } : {}),
    });
    const html = renderReportHtml(report);
    const summary = buildSummary(doc);

    let catalogPath: string | null = null;
    if (!flags.noCatalog) {
      catalogPath = await writeReportCatalog(
        { repo: report.repo, date: report.date, startedAt: report.startedAt },
        { json: doc, html, sarif, summary },
      );
    }

    let outPath: string | null = null;
    if (flags.out) {
      const format = outFormat(flags.out);
      const body =
        format === "json" ? JSON.stringify(doc, null, 2) + "\n"
        : format === "sarif" ? JSON.stringify(sarif, null, 2) + "\n"
        : format === "md" ? renderReportMarkdown(report)
        : html;
      outPath = resolve(flags.out);
      await writePrivateFile(outPath, body);
    }

    for (const w of report.configWarnings ?? []) printErr(`[AEGIS] WARNING: ${w}\n`);
    const behind = behindToolsWarning(report);
    if (behind) printErr(`[AEGIS] ${behind}\n`);
    const warning = noExternalScannerWarning(report);
    if (flags.json) {
      await writeStdout(JSON.stringify(doc, null, 2) + "\n");
      if (warning) process.stderr.write(`[AEGIS] ${warning}\n`);
    } else if (flags.summary) {
      const out = { ...summary, catalogPath, ...(outPath ? { outPath } : {}), ...(warning ? { notice: warning } : {}) };
      await writeStdout(JSON.stringify(out, null, 2) + "\n");
      if (warning) process.stderr.write(`[AEGIS] ${warning}\n`);
    } else {
      printSummary(report, catalogPath);
      if (warning) process.stderr.write(`[AEGIS] ${warning}\n`);
    }
    // A local project upgraded from 0.x may still carry files `aegis install`
    // wrote. Point them out once; never touch them.
    if (resolved.tempCloneDir === null) {
      const legacy = legacyInstallNotice(await findLegacyInstallFiles(dir));
      if (legacy) process.stderr.write(`[AEGIS] ${legacy}\n`);
    }

    // Aegis reports findings; it never gates. Exit 0 whenever the scan ran,
    // unless --strict-tools asked for a tool timeout/crash to fail the run.
    if (flags.strictTools && report.degraded.length > 0) {
      process.stderr.write(`[AEGIS] --strict-tools: ${report.degraded.join(", ")} timed out or crashed (exit ${SCAN_ERROR_EXIT_CODE}).\n`);
      return SCAN_ERROR_EXIT_CODE;
    }
    return 0;
  } catch (error) {
    process.stderr.write(stripControls(`[AEGIS] Scan error: ${error instanceof Error ? error.message : String(error)}\n`));
    return SCAN_ERROR_EXIT_CODE;
  } finally {
    unregisterCleanup?.();
    if (tempCloneDir) {
      await rm(tempCloneDir, { recursive: true, force: true }).catch(() => {});
    }
    // If a signal arrived (e.g. during `git clone`), don't let a "clone
    // failed" return of 3 race the handler's process.exit(130/143).
    const signalCode = interruptedExitCode();
    if (signalCode !== undefined) return signalCode;
  }
}

async function isDirectory(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}
