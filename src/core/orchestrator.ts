import { mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";

import { changedFilesSince, gitRevision, runGit } from "../lib/git.ts";
import { captureNpmEvidence } from "./npm-capture.ts";
import { npmLock, trivyCoveredNpm, trivyFoundNoTargets, trivyOutputSchema } from "../report/npm-evidence.ts";
import {
  SCANNER_BUDGETS,
  SEMGREP_CONFIGS,
  getScannerVersionSafe,
  runScannerWithTimeout,
  wrapSemgrep,
  wrapTrivy,
  scannerCwd,
  wrapTrufflehog,
  wrapZizmor,
  type ScannerResult,
} from "../lib/scanner.ts";
import { behindPin, ensureLatest, findOlderCopies, resolveToolPath } from "../lib/provisioner/manager.ts";
import type { ScannerName } from "../lib/provisioner/types.ts";
import { optionalInstallHint } from "./optional-tools.ts";
import {
  createPathExcluder,
  MAX_BUILTIN_FINDINGS,
  MAX_MATCHES_PER_RULE_PER_FILE,
  runBuiltinScan,
  type CappedMatches,
} from "./builtin-scan.ts";
import { dedupeFindings, relativizeFinding } from "./dedupe.ts";
import { withConfidence } from "./confidence.ts";
import { buildCoverage, planDiffRun, runOnFiles, scannableFiles } from "./diff-scan.ts";
import {
  GITLEAKS_DEFAULT_CONFIG,
  gitleaksArgv,
  gitleaksIgnoreWarning,
  gitleaksToNormalized,
  njsscanArgv,
  njsscanToNormalized,
  zizmorFoundNoInputs,
  zizmorToNormalized,
  zizmorWarnings,
} from "./external-scanners.ts";
import type { NormalizedFinding } from "./findings.ts";
import { applyPathContext } from "./path-context.ts";
import { withOwaspFromCwe } from "./cwe-owasp.ts";
import { BUILTIN_SCANNERS, rulesForScanner, type BuiltinScannerName } from "./patterns.ts";
import {
  defaultRulesConfig,
  emptySelection,
  enabledBuiltins,
  entropyOverride,
  isScannerEnabled,
  disabledReason,
  loadRulesConfig,
  severityOverride,
  type RulesConfig,
  type ScannerSelection,
} from "./rules-config.ts";
import { parseSemgrepFindings, semgrepToNormalized, semgrepWarnings, trivyToNormalized, trufflehogToNormalized } from "./security.ts";
import { semgrepPacksFor } from "./semgrep-packs.ts";
import { applyProjectProfile, detectProjectProfile } from "./project-profile.ts";
import { tallySeverities } from "./severity.ts";
import type { BehindTool, CoverageExclusions, ScanReport, ScannerRun } from "../report/types.ts";

/** External tools `aegis scan` drives, in report order. */
export const EXTERNAL_TOOLS = ["semgrep", "trivy", "trufflehog", "zizmor", "gitleaks", "njsscan"] as const;
export type ExternalTool = (typeof EXTERNAL_TOOLS)[number];

/** Every name `--scanners` / `--scanner-disable` / `aegis-rules.json` accept. */
export const ALL_SCAN_TOOLS: readonly string[] = [...EXTERNAL_TOOLS, ...BUILTIN_SCANNERS];

/** How to get a missing tool, shown next to `skipped (not installed)`. */
export const INSTALL_HINTS: Record<ExternalTool, string> = {
  semgrep: "aegis tools install semgrep",
  trivy: "aegis tools install trivy",
  trufflehog: "aegis tools install trufflehog",
  zizmor: "aegis tools install zizmor",
  gitleaks: optionalInstallHint("gitleaks"),
  njsscan: optionalInstallHint("njsscan"),
};

/**
 * Exit codes a tool uses when it ran correctly. Anything else is a crash,
 * reported as `error` with the tool's own stderr — never hidden as "no findings".
 */
const OK_EXIT_CODES: Record<ExternalTool, number[]> = {
  semgrep: [0, 1],
  trivy: [0],
  trufflehog: [0],
  zizmor: [0],
  gitleaks: [0],
  njsscan: [0, 1],
};

/** Detection: provisioned pin first, then `Bun.which` on PATH. */
export type ToolLocator = (tool: ExternalTool) => string | null;

export const defaultLocator: ToolLocator = (tool) => (isProvisioned(tool) ? resolveToolPath(tool) : Bun.which(tool) ?? null);

/** Tools `aegis tools` installs, as opposed to the optional ones. */
function isProvisioned(tool: ExternalTool): tool is ScannerName {
  return tool === "semgrep" || tool === "trivy" || tool === "trufflehog" || tool === "zizmor";
}

/** The tool with its versions when the copy Aegis installed is behind the pin. `used` is the copy the scan ran, or null. */
function findBehind(tool: ExternalTool, used: { path: string; version: string } | null): BehindTool | undefined {
  const behind = isProvisioned(tool) ? behindPin(tool, used?.path ?? null, used?.version) : undefined;
  return behind && { name: tool, ...behind };
}

/** The report's warning for a tool that is behind: what the scan did instead. */
function behindWarning({ name, installed, required }: BehindTool, usedVersion?: string): string {
  const effect =
    usedVersion === undefined ? "so it did not run"
    : usedVersion === installed ? "and the scan used the older one"
    : `so the scan used another copy from PATH (${usedVersion})`;
  return `Aegis installed ${name} ${installed}, but this version of Aegis needs ${required}, ${effect}. Update it with: aegis tools install ${name}`;
}

export type ScanDirectoryOptions = {
  /** CLI scanner selection (`--scanners` / `--scanner-disable` / `--scanner-enable-all`). */
  selection?: ScannerSelection;
  /**
   * Whether to honour an `aegis-rules.json` found inside the scan target. It is
   * attacker-controlled for a cloned remote repo — a repo could otherwise
   * silence the scanners that judge it — so callers opt in only for local
   * targets the operator chose. Also gates the target's `.aegisignore`, which
   * can hide files from the built-in scan the same way. The target's `.gitignore`
   * is read only when this is true, too (it can hide tracked files likewise).
   */
  trustTargetConfig?: boolean;
  /**
   * Why the target's own configuration was not read, for the report:
   * `flag` (`--ignore-target-config`) or `remote` (a cloned git URL). Only
   * used when `trustTargetConfig` is false.
   */
  targetConfigIgnoredBy?: "flag" | "remote";
  /** Per-tool timeout override in ms (`--timeout`); default is each tool's own budget. */
  timeoutMs?: number;
  /** Opt in to TruffleHog live verification (`--verify-secrets`). Off by default. */
  verifySecrets?: boolean;
  /** Test seam: how external tools are located. */
  locate?: ToolLocator;
  /**
   * Diff mode (`--diff[=<ref>]`): scan only files changed versus `base`
   * (default: merge-base with the default branch), plus uncommitted and
   * untracked files. Outside git it falls back to a full scan, and the
   * report's coverage says why.
   */
  diff?: { base?: string };
};

/** The changed files of a diff-mode scan, as external tools see them. */
type DiffTargets = { changed: string[]; scannable: string[]; verifySecrets: boolean; semgrepPacks?: readonly string[] };

type ScannerOutcome = {
  run: ScannerRun;
  findings: NormalizedFinding[];
  degraded: boolean;
  behind?: BehindTool;
  coveredNpmLock?: boolean;
};

/** Last non-empty stderr lines, trimmed, for the report. Tools' stderr never carries secret values. */
export function summarizeStderr(stderr: string, max = 300): string {
  const text = stderr
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0)
    .slice(-3)
    .join(" | ");
  return text.length > max ? `${text.slice(0, max - 1)}…` : text;
}

/**
 * Classifies a finished tool process. `timeout` and spawn errors pass through;
 * an unexpected exit code becomes `error` with the tool's stderr attached.
 */
type OutputShape = "object" | "array";

/** The top-level JSON each tool prints. TruffleHog prints one object per line and is checked apart. */
const OUTPUT_SHAPE: Record<Exclude<ExternalTool, "trufflehog">, OutputShape> = {
  semgrep: "object",
  trivy: "object",
  zizmor: "array",
  gitleaks: "array",
  njsscan: "object",
};

function jsonShape(text: string): OutputShape | "null" | undefined {
  try {
    const value: unknown = JSON.parse(text);
    if (value === null) return "null";
    if (typeof value !== "object") return undefined;
    return Array.isArray(value) ? "array" : "object";
  } catch {
    return undefined;
  }
}

/** Why a tool's stdout is not a report Aegis can read, or undefined when it is. */
export function unreadableOutput(tool: ExternalTool, stdout: string): string | undefined {
  if (tool === "trufflehog") {
    // JSON lines; no output at all means no secrets.
    const bad = stdout.split("\n").filter((line) => line.trim().length > 0 && jsonShape(line) !== "object").length;
    return bad > 0 ? `unreadable output: ${bad} line(s) are not JSON objects` : undefined;
  }
  if (stdout.trim().length === 0) return "unreadable output: the tool printed nothing";
  const shape = jsonShape(stdout);
  // A Go tool with no results may print `null` for an empty list.
  if (shape === OUTPUT_SHAPE[tool] || (tool === "gitleaks" && shape === "null")) return undefined;
  return shape === undefined ? "unreadable output: not JSON" : `unreadable output: expected a JSON ${OUTPUT_SHAPE[tool]}`;
}

export function classifyResult(tool: ExternalTool, result: ScannerResult): { status: string; error?: string } {
  if (result.status === "timeout") {
    const ms = result.durationMs;
    return { status: "timeout", error: `timed out after ${ms < 1000 ? `${Math.round(ms)}ms` : `${Number((ms / 1000).toFixed(1))}s`}` };
  }
  if (result.status === "error") return { status: "error", error: summarizeStderr(result.stderr) || "failed to start" };
  if (!OK_EXIT_CODES[tool].includes(result.exitCode)) {
    const why = summarizeStderr(result.stderr);
    return { status: "error", error: `exit ${result.exitCode}${why ? `: ${why}` : ""}` };
  }
  // A success exit code with output Aegis cannot read is a failed run: every
  // parser would return no findings, which must not look like a clean scan.
  const unreadable = unreadableOutput(tool, result.stdout);
  if (unreadable) return { status: "error", error: unreadable };
  return { status: "ok" };
}

/** A tool run that finished (whatever its exit code). */
const finished = (result: ScannerResult): boolean => result.status === "ok";

/** Status of a tool that ran but found no input of its kind (no workflows, no lockfile or IaC file). */
export const NOTHING_TO_SCAN = "nothing-to-scan";

function skippedRun(name: string, detail: string, extra?: Partial<ScannerRun>): ScannerOutcome {
  return {
    run: { name, version: extra?.version ?? "—", status: "skipped", durationMs: 0, detail, ...extra },
    findings: [],
    degraded: false,
  };
}

type ExternalSpec = {
  tool: ExternalTool;
  detail: string;
  run: (dir: string, timeoutMs: number | undefined) => Promise<ScannerResult>;
  parse: (stdout: string, dir: string) => NormalizedFinding[];
  /** The tool's own warnings about the run (coverage gaps), shown with its status. */
  warnings?: (stdout: string, dir: string, stderr: string) => string | undefined;
  /**
   * A result that means "nothing to scan" (no inputs for this tool) rather
   * than a clean run or a crash. Returns the note to show in place of the
   * tool's detail; the run is then `nothing-to-scan` with no findings.
   */
  nothingToScan?: (result: ScannerResult) => string | undefined;
};

/**
 * Trivy filesystem scan: dependency CVEs and IaC misconfigurations in one run,
 * so the target is walked and Trivy's databases are loaded once.
 *
 * `--severity` is the floor for *both* scanners, so it is set to MEDIUM for the
 * misconfiguration checks: many network-exposure checks Aegis exists to
 * surface are MEDIUM in Trivy (a Dockerfile exposing port 22, a container that
 * may run as root or escalate privileges), and IaC checks are specific enough
 * per file that MEDIUM is signal rather than noise. LOW checks (mostly
 * hygiene: missing descriptions, resource limits) stay out. Dependency CVEs
 * stay at HIGH,CRITICAL as before: the MEDIUM CVEs this run also returns are
 * dropped by the parser (`minVulnSeverity`), since a lockfile easily carries
 * dozens of them.
 */
export function trivyFsArgs(dir: string, evidence = false): string[] {
  return ["fs", "--scanners", "vuln,misconfig", "--severity", "MEDIUM,HIGH,CRITICAL", "--format", "json", ...(evidence ? ["--list-all-pkgs"] : []), dir];
}

/** An untrusted target gets a config file of our own, because gitleaks would otherwise load the target's. */
async function runGitleaks(dir: string, budgetMs: number, trustTargetConfig: boolean): Promise<ScannerResult> {
  if (trustTargetConfig) return runScannerWithTimeout(gitleaksArgv(dir), budgetMs);
  const own = await mkdtemp(join(tmpdir(), "aegis-gitleaks-"));
  try {
    const config = join(own, "gitleaks.toml");
    await writeFile(config, GITLEAKS_DEFAULT_CONFIG);
    return await runScannerWithTimeout(gitleaksArgv(dir, config), budgetMs, scannerCwd(false));
  } finally {
    await rm(own, { recursive: true, force: true }).catch(() => {});
  }
}

function externalSpecs(opts: { verifySecrets: boolean; trustTargetConfig: boolean; semgrepPacks: readonly string[]; npmEvidence: boolean }): ExternalSpec[] {
  return [
    {
      tool: "semgrep",
      detail: `rule packs: ${opts.semgrepPacks.join(", ")} (fetched from the registry at run time; language / IaC packs added for files found in the target) — ERROR-severity results only`,
      run: (dir, timeoutMs) => wrapSemgrep(dir, { timeoutMs, configs: opts.semgrepPacks, trustTargetConfig: opts.trustTargetConfig }),
      parse: (stdout, dir) => semgrepToNormalized(parseSemgrepFindings(stdout), dir, dir),
      warnings: (stdout, dir) => semgrepWarnings(stdout, dir),
    },
    {
      tool: "trivy",
      detail:
        "dependency CVEs from lockfiles (HIGH,CRITICAL) and IaC misconfigurations in Terraform, CloudFormation, Kubernetes, Helm and Dockerfiles (MEDIUM,HIGH,CRITICAL)",
      run: (dir, timeoutMs) => wrapTrivy(trivyFsArgs(dir, opts.npmEvidence), { timeoutMs, trustTargetConfig: opts.trustTargetConfig }),
      parse: (stdout) => trivyToNormalized(stdout, "", { minVulnSeverity: "high" }),
      // Trivy exits 0 with no Results when it found no lockfile with packages
      // and no IaC file: that is "nothing to scan", not a clean "ok".
      nothingToScan: (result) =>
        finished(result) && OK_EXIT_CODES.trivy.includes(result.exitCode) && trivyFoundNoTargets(result.stdout)
          ? "nothing to scan: no dependency lockfile with packages and no Terraform, CloudFormation, Kubernetes, Helm or Dockerfile found"
          : undefined,
    },
    {
      tool: "trufflehog",
      detail: opts.verifySecrets
        ? "filesystem mode, --no-update; verification ON (--verify-secrets): candidate secrets are checked against their providers — verified hits CRITICAL, others HIGH"
        : "filesystem mode, --no-update --no-verification (secrets are never sent to providers) — hits are HIGH",
      run: (dir, timeoutMs) => wrapTrufflehog(dir, { timeoutMs, verification: opts.verifySecrets }),
      parse: (stdout, dir) => trufflehogToNormalized(stdout, { verification: opts.verifySecrets, root: dir }),
    },
    {
      tool: "zizmor",
      detail: opts.trustTargetConfig
        ? "GitHub Actions workflows and actions — offline audits, regular persona, severity low and up"
        : "GitHub Actions workflows and actions — offline audits, regular persona, severity low and up; the target's zizmor config, ignore comments and .gitignore are not honoured",
      run: (dir, timeoutMs) => wrapZizmor(dir, { timeoutMs, trustTargetConfig: opts.trustTargetConfig }),
      parse: (stdout, dir) => zizmorToNormalized(stdout, dir),
      warnings: (_stdout, _dir, stderr) => zizmorWarnings(stderr),
      nothingToScan: (result) =>
        finished(result) && zizmorFoundNoInputs(result.exitCode, result.stderr)
          ? "no GitHub Actions workflows, actions or Dependabot files to audit"
          : undefined,
    },
    {
      // gitleaks output embeds the plaintext secret, so — like TruffleHog — it is
      // run uncached and only its normalized (value-free) findings are kept.
      tool: "gitleaks",
      detail: "optional — directory mode, default gitleaks rule set; never cached (raw output embeds secrets)",
      run: (dir, timeoutMs) => runGitleaks(dir, timeoutMs ?? SCANNER_BUDGETS.trufflehog, opts.trustTargetConfig),
      parse: (stdout, dir) => gitleaksToNormalized(stdout, dir),
      warnings: (_stdout, dir) => (opts.trustTargetConfig ? undefined : gitleaksIgnoreWarning(dir)),
    },
    {
      tool: "njsscan",
      detail: "optional — Node.js SAST, semantic rules for express/template injection sinks",
      run: (dir, timeoutMs) => runScannerWithTimeout(njsscanArgv(dir), timeoutMs ?? SCANNER_BUDGETS.semgrep, scannerCwd(opts.trustTargetConfig)),
      parse: (stdout, dir) => njsscanToNormalized(stdout, dir),
    },
  ];
}

async function runExternal(
  spec: ExternalSpec,
  dir: string,
  options: { selection: ScannerSelection; config: RulesConfig; timeoutMs?: number; locate: ToolLocator; diff?: DiffTargets; trustTargetConfig: boolean },
): Promise<ScannerOutcome> {
  const { tool } = spec;
  if (!isScannerEnabled(tool, options.selection, options.config)) {
    return skippedRun(tool, disabledReason(tool, options.selection, options.config));
  }
  const path = options.locate(tool);
  if (!path) {
    const behind = findBehind(tool, null);
    const skipped = skippedRun(tool, `skipped (not installed) — ${spec.detail}`, {
      version: "not installed",
      installHint: INSTALL_HINTS[tool],
      ...(behind ? { warning: behindWarning(behind) } : {}),
    });
    return behind ? { ...skipped, behind } : skipped;
  }

  let detail = spec.detail;
  let run = () => spec.run(dir, options.timeoutMs);
  if (options.diff) {
    const plan = planDiffRun(tool, options.diff.changed, options.diff.scannable);
    if (plan.kind === "skip") return skippedRun(tool, plan.reason);
    if (plan.kind === "whole") detail = `${spec.detail}; ${plan.note}`;
    else {
      const { files } = plan;
      const verify = options.diff.verifySecrets;
      detail = `${spec.detail}; diff mode: ${files.length} changed file(s)`;
      run = () => runOnFiles(tool as "semgrep" | "trufflehog", files, options.timeoutMs, verify, options.diff?.semgrepPacks, options.trustTargetConfig);
    }
  }

  const result = await run();
  const emptyNote = spec.nothingToScan?.(result);
  const { status, error } = emptyNote ? { status: NOTHING_TO_SCAN, error: undefined } : classifyResult(tool, result);
  const outputSchemaVersion = tool === "trivy" && (status === "ok" || status === NOTHING_TO_SCAN) ? trivyOutputSchema(result.stdout) : undefined;
  const failed = status === "error" || status === "timeout";
  const findings = failed || emptyNote ? [] : spec.parse(result.stdout, dir);
  const version = await getScannerVersionSafe(tool);
  const behind = findBehind(tool, { path, version });
  const warning = [failed ? undefined : spec.warnings?.(result.stdout, dir, result.stderr), behind && behindWarning(behind, version)]
    .filter(Boolean)
    .join("; ");
  return {
    run: {
      name: tool,
      version,
      status,
      durationMs: result.durationMs,
      detail: emptyNote ?? detail,
      ...(error ? { error } : {}),
      ...(warning ? { warning } : {}),
      ...(outputSchemaVersion !== undefined ? { outputSchemaVersion } : {}),
    },
    findings,
    degraded: failed,
    ...(behind ? { behind } : {}),
    ...(tool === "trivy" && result.status === "ok" && status === "ok" && trivyCoveredNpm(result.stdout) ? { coveredNpmLock: true } : {}),
  };
}

/**
 * Names the matches a family left out because a rule hit the per-file cap, so a
 * file that holds more than the cap is not silently reported as if it held only
 * the cap. Lists the first three files, then a count.
 */
export function cappedWarning(family: string, capped: CappedMatches[]): string | undefined {
  const mine = capped.filter((c) => c.ruleId.startsWith(`${family}/`));
  if (mine.length === 0) return undefined;
  const total = mine.reduce((sum, c) => sum + c.omitted, 0);
  const shown = mine
    .slice(0, 3)
    .map((c) => `${c.ruleId.slice(family.length + 1)} in ${c.file} (+${c.omitted})`)
    .join(", ");
  const more = mine.length > 3 ? `, and ${mine.length - 3} more` : "";
  return `${total} more match(es) not reported: a rule reports at most ${MAX_MATCHES_PER_RULE_PER_FILE} per file — ${shown}${more}`;
}

/**
 * The families to blame for the shared finding cap: those whose findings fill
 * the capped result. A family with no findings in it did not overflow anything,
 * so its run carries no cap warning.
 */
export function overflowedFamilies(truncated: boolean, findings: { scanner: string }[]): Set<string> {
  return new Set(truncated ? findings.map((f) => f.scanner) : []);
}

/**
 * Warns when the built-in walk read no files at all: the built-in families then
 * reported nothing, which is not the same as a clean result. Names the number of
 * paths ignore rules hid, since a `.gitignore` or `.aegisignore` that excludes
 * the tree is the usual cause.
 */
export function noFilesWarning(filesScanned: number, ignoredByRules: number): string | undefined {
  if (filesScanned > 0) return undefined;
  return ignoredByRules > 0
    ? `no files were scanned: ${ignoredByRules} path(s) were hidden by exclude_paths, .aegisignore or .gitignore, so these rules found nothing`
    : "no files were scanned (the directory is empty or holds only binary, lockfile, vendored or oversized files), so these rules found nothing";
}

/**
 * Built-in regex scanners. One filesystem pass feeds every enabled family; each
 * is reported separately with the match time attributable to its own rules.
 */
async function runBuiltins(
  dir: string,
  selection: ScannerSelection,
  config: RulesConfig,
  trustTargetConfig: boolean,
  onlyFiles?: string[],
): Promise<{ outcomes: ScannerOutcome[]; filesScanned: number; excluded: CoverageExclusions }> {
  const active = enabledBuiltins(selection, config);
  const severityOverrides: Partial<Record<BuiltinScannerName, ReturnType<typeof severityOverride>>> = {};
  const entropyOverrides: Partial<Record<BuiltinScannerName, number>> = {};
  for (const name of active) {
    const severity = severityOverride(name, config);
    if (severity) severityOverrides[name] = severity;
    const entropy = entropyOverride(name, config);
    if (entropy != null) entropyOverrides[name] = entropy;
  }

  const outcome = active.length > 0
    ? await runBuiltinScan(dir, {
        scanners: active,
        extraIgnorePatterns: config.exclude_paths,
        severityOverrides,
        entropyOverrides,
        useTargetIgnoreFile: trustTargetConfig,
        useInlineIgnores: trustTargetConfig,
        ...(onlyFiles ? { onlyFiles } : {}),
      })
    : {
        findings: [], filesScanned: 0, ignoredByRules: 0, skippedOversized: 0, skippedBinary: 0, skippedOther: 0, skippedLongLines: 0, skippedDirs: 0,
        durationByScanner: {} as Record<string, number>, truncated: false, capped: [],
      };

  const byScanner = new Map<BuiltinScannerName, NormalizedFinding[]>(active.map((s) => [s, []]));
  for (const finding of outcome.findings) {
    // The secret family's rules are all hard-coded credentials (CWE-798); the
    // id lets them de-duplicate against TruffleHog / Gitleaks hits on the same line.
    const tagged = finding.scanner === "gitleaks-replacement" && !finding.cwe ? { ...finding, cwe: ["CWE-798"] } : finding;
    byScanner.get(finding.scanner as BuiltinScannerName)?.push(tagged);
  }

  const overflowed = overflowedFamilies(outcome.truncated, outcome.findings);
  const truncationWarning = `finding cap reached (${MAX_BUILTIN_FINDINGS}): files after the cap were not scanned and results are truncated`;
  // An empty diff is not a blind spot: there was nothing to read.
  const emptyWalkWarning = onlyFiles?.length === 0 ? undefined : noFilesWarning(outcome.filesScanned, outcome.ignoredByRules);
  const outcomes = BUILTIN_SCANNERS.map((name): ScannerOutcome => {
    const rules = rulesForScanner(name);
    if (!active.includes(name)) {
      return skippedRun(name, disabledReason(name, selection, config), {
        version: "builtin",
        ruleCount: rules.length,
      });
    }
    return {
      run: {
        name,
        version: "builtin",
        status: "ok",
        durationMs: (outcome.durationByScanner as Record<string, number>)[name] ?? 0,
        ruleCount: rules.length,
        detail: `${outcome.filesScanned} files, rules: ${rules.join(", ")}${overflowed.has(name) ? " (finding cap reached — results truncated)" : ""}`,
        ...(() => {
          const warning = [cappedWarning(name, outcome.capped), overflowed.has(name) ? truncationWarning : undefined, emptyWalkWarning]
            .filter(Boolean)
            .join("; ");
          return warning ? { warning } : {};
        })(),
      },
      findings: byScanner.get(name) ?? [],
      degraded: false,
    };
  });

  return {
    outcomes,
    filesScanned: outcome.filesScanned,
    excluded: {
      ignoreRules: outcome.ignoredByRules,
      oversized: outcome.skippedOversized,
      binary: outcome.skippedBinary,
      other: outcome.skippedOther,
      longLines: outcome.skippedLongLines,
      skippedDirs: outcome.skippedDirs,
    },
  };
}

async function getCommit(dir: string): Promise<string> {
  try {
    const result = await runGit(["-C", dir, "rev-parse", "--short", "HEAD"]);
    return result.exitCode === 0 && result.stdout.trim() ? result.stdout.trim() : "no-git";
  } catch {
    return "no-git";
  }
}

/**
 * Runs every selected tool against a local directory **in parallel**, each
 * under its own timeout, then normalizes paths, applies `exclude_paths`,
 * de-duplicates across tools and builds the report. A tool that is missing is
 * `skipped` with an install hint; one that times out or crashes is shown as
 * `timeout` / `error` and listed in `degraded` — never silently dropped.
 */
export async function scanDirectory(dir: string, options?: ScanDirectoryOptions): Promise<ScanReport> {
  const startedAt = new Date();
  const t0 = performance.now();
  const selection = options?.selection ?? emptySelection();
  const loaded = options?.trustTargetConfig ? await loadRulesConfig(dir, ALL_SCAN_TOOLS) : { config: defaultRulesConfig(), warnings: [] };
  const { config } = loaded;
  const locate = options?.locate ?? defaultLocator;
  // An older copy is never located, so the scan would skip the tool before the
  // opt-in update is reached. `ensureLatest` does nothing unless it is on.
  await Promise.all(
    EXTERNAL_TOOLS.filter(isProvisioned)
      .filter((tool) => isScannerEnabled(tool, selection, config) && !locate(tool) && findOlderCopies(tool).length > 0)
      .map((tool) => ensureLatest(tool)),
  );
  // The pack walk only runs when Semgrep will; a skipped row lists the base packs.
  const semgrepPacks =
    isScannerEnabled("semgrep", selection, config) && locate("semgrep")
      ? await semgrepPacksFor(dir, { excludePaths: config.exclude_paths })
      : [...SEMGREP_CONFIGS];


  // `exclude_paths` is applied once, to every scanner. The built-in walker
  // already skipped these files; the external scanners did not, and dropping
  // their findings here is what makes the setting mean the same thing for all.
  const isExcluded = createPathExcluder(dir, config.exclude_paths);

  const selected = options?.diff ? await changedFilesSince(dir, options.diff.base) : undefined;
  const changed = selected?.ok ? selected.files : undefined;
  const diffTargets: DiffTargets | undefined = changed
    ? { changed, scannable: await scannableFiles(dir, changed, isExcluded), verifySecrets: options?.verifySecrets ?? false, semgrepPacks }
    : undefined;

  // What the project is and ships, read before any finding is judged.
  const project = await detectProjectProfile(dir);
  const npmBefore = !options?.diff && !isExcluded(npmLock) && isScannerEnabled("trivy", selection, config) && locate("trivy")
    ? await captureNpmEvidence(dir, await gitRevision(dir)) : undefined;
  const specs = externalSpecs({
    verifySecrets: options?.verifySecrets ?? false,
    trustTargetConfig: options?.trustTargetConfig ?? false,
    semgrepPacks,
    npmEvidence: npmBefore !== undefined,
  });

  const [builtinResult, ...externals] = await Promise.all([
    runBuiltins(dir, selection, config, options?.trustTargetConfig ?? false, changed),
    ...specs.map((spec) => runExternal(spec, dir, { selection, config, timeoutMs: options?.timeoutMs, locate, diff: diffTargets, trustTargetConfig: options?.trustTargetConfig ?? false })),
  ]);

  // Tools may echo either the path they were given or its realpath (macOS
  // /tmp → /private/tmp); both must come out repo-relative.
  const realDir = await realpath(dir).catch(() => dir);
  const outcomes: ScannerOutcome[] = [...externals, ...builtinResult.outcomes].map((o) => ({
    ...o,
    findings: o.findings
      .filter((f) => !isExcluded(f.location?.file))
      .map((f) => applyProjectProfile(withOwaspFromCwe(applyPathContext(relativizeFinding(f, dir, realDir))), project)),
  }));

  const raw = outcomes.flatMap((o) => o.findings);
  const findings = withConfidence(dedupeFindings(raw));
  const scanners = outcomes.map((o) => o.run);
  const behindTools = outcomes.flatMap((o) => (o.behind ? [o.behind] : []));
  const revision = await gitRevision(dir);
  const npmAfter = npmBefore && externals.some(o => o.coveredNpmLock) ? await captureNpmEvidence(dir, revision) : undefined;

  return {
    repo: basename(dir),
    target: dir,
    date: startedAt.toISOString().slice(0, 10),
    startedAt: startedAt.toISOString(),
    commit: await getCommit(dir),
    counts: tallySeverities(findings),
    findings,
    rawFindingCount: raw.length,
    degraded: outcomes.filter((o) => o.degraded).map((o) => o.run.name),
    skipped: outcomes.filter((o) => o.run.status === "skipped" && o.run.installHint).map((o) => o.run.name),
    scanners,
    ...(npmAfter && npmBefore?.revision === npmAfter.revision && npmBefore.digest === npmAfter.digest ? { npmEvidence: npmAfter } : {}),
    durationMs: performance.now() - t0,
    filesScanned: builtinResult.filesScanned,
    coverage: buildCoverage({
      ...(selected?.ok ? { diff: { baseRef: selected.baseRef, mergeBase: selected.mergeBase, changedFiles: selected.files.length } } : {}),
      ...(selected && !selected.ok ? { fallbackReason: selected.reason } : {}),
      revision,
      filesScanned: builtinResult.filesScanned,
      excluded: builtinResult.excluded,
      scanners,
      targetConfig: options?.trustTargetConfig ? (loaded.invalid ? "invalid-rules" : "honoured") : options?.targetConfigIgnoredBy === "flag" ? "ignored-flag" : options?.targetConfigIgnoredBy === "remote" ? "ignored-remote" : "ignored",
      selection,
    }),
    project,
    ...(loaded.warnings.length > 0 ? { configWarnings: loaded.warnings } : {}),
    ...(behindTools.length > 0 ? { behindTools } : {}),
  };
}
