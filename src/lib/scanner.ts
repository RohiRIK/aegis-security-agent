import crypto from "node:crypto";
import { stat } from "node:fs/promises";
import { join } from "node:path";

import {
  CACHE_DIR,
  computeCacheKey,
  computeScopeHash,
  getCacheTtl,
  isCacheableScanner,
  purgeUncacheableEntries,
  readCacheEntry,
  shouldSkipCache,
  writeCacheEntry,
} from "./scan-cache.ts";

export async function resolveScanner(scanner: string): Promise<string> {
  try {
    const { ensureLatest, resolveToolPath } = require("./provisioner/manager.ts") as {
      ensureLatest: (scanner: string) => Promise<void>;
      resolveToolPath: (scanner: string) => string | null;
    };
    await ensureLatest(scanner as never);
    return resolveToolPath(scanner as never) ?? scanner;
  } catch {
    return scanner;
  }
}

export type ScannerResult = {
  status: "ok" | "timeout" | "error" | "cached";
  exitCode: number;
  stdout: string;
  stderr: string;
  degraded: boolean;
  durationMs: number;
};

export const SCANNER_BUDGETS = {
  semgrep: 120_000,
  trivy: 60_000,
  trufflehog: 90_000,
  zizmor: 60_000,
} as const;

/** How long a timed-out tool gets to exit after SIGTERM before its whole group is SIGKILLed. */
export const KILL_GRACE_MS = 2_000;

function groupAlive(pid: number): boolean {
  try {
    process.kill(-pid, 0);
    return true;
  } catch {
    return false;
  }
}

/**
 * Stops a tool and everything it spawned. Tools run as the leader of their own
 * process group (`detached`), so `-pid` reaches grandchildren too (Semgrep
 * forks workers that a plain `proc.kill()` leaves running). SIGTERM first,
 * SIGKILL for whatever is still in the group after the grace period.
 */
async function killProcessGroup(proc: { pid: number; kill: (signal?: number | NodeJS.Signals) => void }, graceMs: number): Promise<void> {
  const { pid } = proc;
  try {
    process.kill(-pid, "SIGTERM");
  } catch {
    try {
      proc.kill("SIGTERM");
    } catch {
      return;
    }
  }
  const deadline = performance.now() + graceMs;
  while (groupAlive(pid) && performance.now() < deadline) await Bun.sleep(25);
  if (groupAlive(pid)) {
    try {
      process.kill(-pid, "SIGKILL");
    } catch {
      try {
        proc.kill("SIGKILL");
      } catch {
        // already gone
      }
    }
  }
}

type GroupLeader = { pid: number; kill: (signal?: number | NodeJS.Signals) => void };

/**
 * Tracked processes currently running (scanner tools, `git clone`,
 * `--version` probes). Each leads its own process group (`detached`), so a
 * Ctrl-C to the terminal does not reach them and nothing else would stop
 * them if `aegis scan` were interrupted.
 */
const inFlight = new Set<GroupLeader>();

/**
 * Spawns a process as the leader of its own group and records it so SIGINT /
 * SIGTERM (and {@link killInFlightScanners}) can stop it and its children.
 * Used for scanner tools, `git clone`, and `--version` probes.
 */
function envForSpawn(extra?: Record<string, string | undefined>): Record<string, string> | undefined {
  if (!extra) return undefined;
  const merged = { ...process.env, ...extra };
  const env: Record<string, string> = {};
  for (const [key, value] of Object.entries(merged)) {
    if (typeof value === "string") env[key] = value;
  }
  return env;
}

export function spawnTracked(argv: string[], options?: { cwd?: string; env?: Record<string, string | undefined> }) {
  const proc = Bun.spawn(argv, {
    cwd: options?.cwd,
    env: envForSpawn(options?.env),
    stdout: "pipe",
    stderr: "pipe",
    detached: true,
  });
  inFlight.add(proc);
  void proc.exited.then(() => inFlight.delete(proc), () => inFlight.delete(proc));
  return proc;
}

/** Like `runCommandCapture`, but the child is process-group tracked. */
export async function runTrackedCommandCapture(
  argv: string[],
  options?: { cwd?: string; env?: Record<string, string | undefined> },
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  const proc = spawnTracked(argv, { cwd: options?.cwd, env: options?.env });
  const [exitCode, stdout, stderr] = await Promise.all([
    proc.exited,
    new Response(proc.stdout).text(),
    new Response(proc.stderr).text(),
  ]);
  return { exitCode, stdout, stderr };
}

/** How many tool processes are running right now (for tests and diagnostics). */
export function inFlightScannerCount(): number {
  return inFlight.size;
}

/** Stops every running tool's process group (SIGTERM, then SIGKILL after `graceMs`). */
export async function killInFlightScanners(graceMs = KILL_GRACE_MS): Promise<void> {
  await Promise.all([...inFlight].map((proc) => killProcessGroup(proc, graceMs)));
  inFlight.clear();
}

/** Extra work to do on SIGINT/SIGTERM, e.g. removing a temp clone. */
const signalCleanups = new Set<() => Promise<void> | void>();

/** Registers cleanup for an interrupted scan. Returns a function that unregisters it. */
export function onScanInterrupt(fn: () => Promise<void> | void): () => void {
  signalCleanups.add(fn);
  return () => signalCleanups.delete(fn);
}

/** Exit code for a signal, shell convention: 128 + signal number (SIGINT 130, SIGTERM 143). */
export const SIGNAL_EXIT_CODES = { SIGINT: 130, SIGTERM: 143 } as const;

let uninstallSignalHandlers: (() => void) | undefined;
let interrupted = false;
let lastSignal: keyof typeof SIGNAL_EXIT_CODES | undefined;

/** Exit code for a signal already being handled, or undefined if none. */
export function interruptedExitCode(): number | undefined {
  return lastSignal ? SIGNAL_EXIT_CODES[lastSignal] : undefined;
}

/**
 * Installs SIGINT/SIGTERM handlers (once per process) that stop every running
 * tracked process group (tools, `git clone`, `--version` probes), run
 * registered cleanups (including a temp clone, registered as soon as the
 * directory is created), and exit 130 / 143. A second signal while cleaning
 * up SIGKILLs at once. Returns a function that removes the handlers and
 * clears the interrupted state; a second call while installed is a no-op that
 * returns the same function.
 */
export function installScanSignalHandlers(exit: (code: number) => void = (code) => process.exit(code)): () => void {
  if (uninstallSignalHandlers) return uninstallSignalHandlers;
  const listeners: Array<[NodeJS.Signals, () => void]> = [];
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    const listener = () => {
      const code = SIGNAL_EXIT_CODES[signal];
      lastSignal = signal;
      if (interrupted) {
        // Second signal: no more grace.
        void killInFlightScanners(0).finally(() => exit(code));
        return;
      }
      interrupted = true;
      process.stderr.write(`\n[AEGIS] ${signal}: stopping ${inFlight.size} running tool(s)…\n`);
      void (async () => {
        await killInFlightScanners(KILL_GRACE_MS).catch(() => {});
        for (const fn of signalCleanups) await Promise.resolve(fn()).catch(() => {});
        exit(code);
        // The real `exit` never returns. A replacement that does (tests, an
        // embedding host) must not leave the process reporting "interrupted"
        // to every later scan.
        interrupted = false;
        lastSignal = undefined;
      })();
    };
    listeners.push([signal, listener]);
    process.on(signal, listener);
  }
  uninstallSignalHandlers = () => {
    for (const [signal, listener] of listeners) process.off(signal, listener);
    uninstallSignalHandlers = undefined;
    interrupted = false;
    lastSignal = undefined;
  };
  return uninstallSignalHandlers;
}

export async function runScannerWithTimeout(
  argv: string[],
  budgetMs: number,
  options?: { killGraceMs?: number; env?: Record<string, string | undefined> },
): Promise<ScannerResult> {
  const startedAt = performance.now();
  let timer: ReturnType<typeof setTimeout> | undefined;

  try {
    const proc = spawnTracked(argv, options?.env ? { env: options.env } : undefined);

    const timeout = new Promise<{ status: "timeout" }>((resolve) => {
      timer = setTimeout(() => resolve({ status: "timeout" }), budgetMs);
    });

    const completion = proc.exited.then((exitCode) => ({ status: "completed" as const, exitCode }));
    const outcome = await Promise.race([completion, timeout]);
    clearTimeout(timer);

    if (outcome.status === "timeout") {
      await killProcessGroup(proc, options?.killGraceMs ?? KILL_GRACE_MS);
      return {
        status: "timeout",
        exitCode: -1,
        stdout: "",
        stderr: "",
        degraded: true,
        durationMs: budgetMs,
      };
    }

    const durationMs = performance.now() - startedAt;
    const [stdout, stderr] = await Promise.all([
      new Response(proc.stdout).text(),
      new Response(proc.stderr).text(),
    ]);

    return {
      status: "ok",
      exitCode: outcome.exitCode,
      stdout,
      stderr,
      degraded: false,
      durationMs,
    };
  } catch (error) {
    clearTimeout(timer);
    // Binary not found, not executable, or stream read failure — degrade
    // instead of throwing so a missing scanner never aborts the whole scan.
    return {
      status: "error",
      exitCode: -1,
      stdout: "",
      stderr: error instanceof Error ? error.message : String(error),
      degraded: true,
      durationMs: performance.now() - startedAt,
    };
  }
}

export const scannerRunner = {
  runScannerWithTimeout,
  getScannerVersion,
};

/** Best-effort scanner version for reporting; returns "unknown" when unavailable. */
export async function getScannerVersionSafe(scanner: string): Promise<string> {
  return getScannerVersion(scanner);
}

const versionCache = new Map<string, string>();

/**
 * Reduces a `--version` banner to a single version token.
 * Trivy prints a multi-line block (`Version: 0.70.0\nVulnerability DB:\n ...`)
 * and TruffleHog prefixes its own name; taking raw stdout put the whole banner
 * into the report's Version column.
 */
export function normalizeVersionOutput(raw: string): string {
  const firstLine = raw
    .split("\n")
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return "unknown";
  // Prefer the first dotted-numeric token — that survives every banner shape
  // ("Version: 0.70.0", "trufflehog 3.96.0", "gitleaks version 8.18.0").
  const version = firstLine.match(/\bv?(\d+\.\d+(?:\.\d+)?(?:[-+][\w.]+)?)/);
  return version?.[1] ?? firstLine;
}

async function getScannerVersion(scanner: string): Promise<string> {
  const cached = versionCache.get(scanner);
  if (cached) {
    return cached;
  }

  try {
    const proc = spawnTracked([await resolveScanner(scanner), "--version"]);
    const exitCode = await proc.exited;
    if (exitCode === 0) {
      const version = normalizeVersionOutput(await new Response(proc.stdout).text());
      versionCache.set(scanner, version);
      return version;
    }
  } catch {
    // scanner not available — use fallback
  }

  versionCache.set(scanner, "unknown");
  return "unknown";
}

function hashConfig(config: string): string {
  return crypto.createHash("sha256").update(config).digest("hex").slice(0, 16);
}

async function getMtimeMs(filePath: string): Promise<number> {
  try {
    const fileStat = await stat(filePath);
    return fileStat.mtimeMs;
  } catch {
    return 0;
  }
}

/** Cache entries from before the allowlist are cleared once per process. */
let legacyCachePurged = false;

async function purgeLegacyCacheOnce(): Promise<void> {
  if (legacyCachePurged) return;
  legacyCachePurged = true;
  await purgeUncacheableEntries(join(process.cwd(), CACHE_DIR));
}

async function readScannerCache(
  scanner: string,
  config: string,
  scopePaths: string[],
): Promise<{ key: string; cached: ScannerResult | null }> {
  await purgeLegacyCacheOnce();

  // A scanner that may not be written must also never be *read*: entries left
  // by an earlier build would otherwise keep serving raw stdout from disk.
  if (!isCacheableScanner(scanner)) {
    return { key: "", cached: null };
  }

  const mtimes = await Promise.all(scopePaths.map((filePath) => getMtimeMs(filePath)));
  const scopeHash = computeScopeHash(scopePaths, mtimes);
  const version = await scannerRunner.getScannerVersion(scanner);
  const configHash = hashConfig(config);
  const key = computeCacheKey(scanner, version, configHash, scopeHash);
  const entry = await readCacheEntry(join(process.cwd(), CACHE_DIR), key);

  if (!entry) {
    return { key, cached: null };
  }

  return {
    key,
    cached: {
      ...entry.result,
      status: "cached",
    },
  };
}

async function writeScannerCache(scanner: string, key: string, result: ScannerResult): Promise<void> {
  if (shouldSkipCache(result, scanner)) {
    return;
  }

  await writeCacheEntry(join(process.cwd(), CACHE_DIR), {
    key,
    timestamp: Date.now(),
    ttl: getCacheTtl(scanner),
    result,
  });
}

/** Per-call options for the external scanner wrappers. */
export type WrapOptions = {
  /** Overrides the tool's default budget from `SCANNER_BUDGETS`. */
  timeoutMs?: number;
};

/**
 * Semgrep rule packs fetched from the registry at runtime (never vendored) and
 * always passed. Language / IaC packs are added on top of these when the
 * target holds matching files (see `core/semgrep-packs.ts`).
 */
// `p/javascript` adds the Express / Sequelize / Node rules (SQL injection via
// `sequelize.query` template strings, code-string concatenation) that the two
// generic packs do not carry; Semgrep only runs it on JS / TS files.
export const SEMGREP_CONFIGS = ["p/security-audit", "p/secrets", "p/javascript"] as const;

/** Pure flags for the Semgrep scan. `--metrics=off` stops Semgrep's usage telemetry. */
export function semgrepScanFlags(configs: readonly string[] = SEMGREP_CONFIGS): string[] {
  return [...configs.map((c) => `--config=${c}`), "--json", "--metrics=off"];
}

export function semgrepArgv(bin: string, filePath: string, configs: readonly string[] = SEMGREP_CONFIGS): string[] {
  return [bin, "scan", ...semgrepScanFlags(configs), filePath];
}

export type SemgrepWrapOptions = WrapOptions & {
  /** Rule packs to run; defaults to `SEMGREP_CONFIGS`. */
  configs?: readonly string[];
};

export async function wrapSemgrep(filePath: string, options?: SemgrepWrapOptions): Promise<ScannerResult> {
  const configs = options?.configs ?? SEMGREP_CONFIGS;
  // The cache key is built from the exact flags passed, so the packs chosen
  // for this target (which depend on its contents) cannot drift out of it.
  const config = semgrepScanFlags(configs).join("|");
  const { key, cached } = await readScannerCache("semgrep", config, [filePath]);

  if (cached) {
    return cached;
  }

  const result = await scannerRunner.runScannerWithTimeout(
    semgrepArgv(await resolveScanner("semgrep"), filePath, configs),
    options?.timeoutMs ?? SCANNER_BUDGETS.semgrep,
  );

  await writeScannerCache("semgrep", key, result);
  return result;
}

export async function wrapTrivy(args: string[], options?: WrapOptions): Promise<ScannerResult> {
  const config = args.join("|");
  const { key, cached } = await readScannerCache("trivy", config, args);

  if (cached) {
    return cached;
  }

  const result = await scannerRunner.runScannerWithTimeout(
    [await resolveScanner("trivy"), ...args],
    options?.timeoutMs ?? SCANNER_BUDGETS.trivy,
  );
  await writeScannerCache("trivy", key, result);
  return result;
}

export type TrufflehogOptions = WrapOptions & {
  /**
   * Opt in to TruffleHog's live verification (it calls each provider's API
   * with the candidate secret). Off unless `aegis scan --verify-secrets`.
   */
  verification?: boolean;
};

/**
 * Pure argv for the TruffleHog filesystem scan.
 *
 * - `--no-update` is always passed: TruffleHog otherwise self-updates in place,
 *   replacing a sha256-pinned binary with whatever is newest.
 * - `--no-verification` is passed unless verification was explicitly opted in,
 *   so candidate secrets are never sent to their providers by default.
 */
export function trufflehogArgv(bin: string, targetPath: string, verification = false): string[] {
  return [
    bin,
    "filesystem",
    "--json",
    "--no-update",
    ...(verification ? [] : ["--no-verification"]),
    targetPath,
  ];
}

export async function wrapTrufflehog(targetPath: string, options?: TrufflehogOptions): Promise<ScannerResult> {
  // SECRETS SCANNER — never cache. TruffleHog's `--json` output embeds the
  // plaintext secret value (Raw/RawV2 fields). Persisting raw stdout to
  // .aegis/scan-cache would write real secrets to disk, violating the
  // no-secret-persistence directive. Only normalized findings (secret stripped)
  // may be stored; the raw stdout stays in memory for the life of the scan.
  return scannerRunner.runScannerWithTimeout(
    trufflehogArgv(await resolveScanner("trufflehog"), targetPath, options?.verification ?? false),
    options?.timeoutMs ?? SCANNER_BUDGETS.trufflehog,
  );
}

export type ZizmorOptions = WrapOptions & {
  /**
   * Whether the scan target's own zizmor configuration and ignore comments may
   * apply. A cloned or untrusted repo could otherwise silence the audits that
   * judge it (`zizmor.yml`, `# zizmor: ignore[...]`) or hide workflows behind
   * its `.gitignore`, so all three are switched off unless the target is trusted.
   */
  trustTargetConfig?: boolean;
};

/**
 * Pure argv for the zizmor audit of a directory.
 *
 * - `--offline` keeps zizmor off the network: no online audits, and a
 *   `GH_TOKEN` in the environment is never sent anywhere.
 * - `--no-exit-codes` makes exit 0 mean "the audit ran"; findings are read
 *   from the JSON, not from zizmor's 10–14 severity exit codes.
 * - `--min-severity low` drops informational findings.
 * - Untrusted targets get `--no-config --no-ignores --collect=all`.
 */
export function zizmorArgv(bin: string, targetPath: string, trustTargetConfig = false): string[] {
  return [
    bin,
    "--format", "json-v1",
    "--offline",
    "--no-progress",
    "--no-exit-codes",
    "--color", "never",
    "--min-severity", "low",
    ...(trustTargetConfig ? [] : ["--no-config", "--no-ignores", "--collect=all"]),
    targetPath,
  ];
}

export async function wrapZizmor(targetPath: string, options?: ZizmorOptions): Promise<ScannerResult> {
  // Never cached: zizmor's JSON quotes the workflow text around each finding
  // (`concrete.feature`), which can hold a hard-coded registry password.
  // RUST_BACKTRACE=0 keeps a crash's stderr tail readable in the report.
  return scannerRunner.runScannerWithTimeout(
    zizmorArgv(await resolveScanner("zizmor"), targetPath, options?.trustTargetConfig ?? false),
    options?.timeoutMs ?? SCANNER_BUDGETS.zizmor,
    { env: { RUST_BACKTRACE: "0" } },
  );
}
