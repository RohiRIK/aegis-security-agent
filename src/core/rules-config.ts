import { readRepoFile } from "../lib/repo-file.ts";

import type { Severity } from "./findings.ts";
import { BUILTIN_SCANNERS, type BuiltinScannerName } from "./patterns.ts";

/**
 * Optional per-repo scanner configuration, read from `aegis-rules.json` at the
 * scan target's root. Everything is optional: an absent or malformed file
 * yields defaults, because a config parse error must never be the reason a
 * security scan does not run.
 */

export type ScannerConfig = {
  enabled?: boolean;
  /** Forces every finding from this scanner to a fixed severity. */
  severity?: Severity;
  /** Overrides the entropy gate for this scanner's entropy-gated rules. */
  entropy_threshold?: number;
};

export type RulesConfig = {
  /** Extra gitignore-style path patterns excluded from the built-in walk. */
  exclude_paths: string[];
  /** Per-scanner overrides, keyed by scanner name (`scanners`, or legacy `custom_scanners`). */
  scanners: Record<string, ScannerConfig>;
};

export const RULES_CONFIG_FILENAME = "aegis-rules.json";

export function defaultRulesConfig(): RulesConfig {
  return { exclude_paths: [], scanners: {} };
}

const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseScannerConfig(raw: unknown): ScannerConfig {
  if (!isRecord(raw)) return {};
  const config: ScannerConfig = {};
  if (typeof raw.enabled === "boolean") config.enabled = raw.enabled;
  if (typeof raw.severity === "string" && SEVERITIES.includes(raw.severity as Severity)) {
    config.severity = raw.severity as Severity;
  }
  if (typeof raw.entropy_threshold === "number" && Number.isFinite(raw.entropy_threshold)) {
    config.entropy_threshold = raw.entropy_threshold;
  }
  return config;
}

/** Parses config text. Unknown keys and wrong types are dropped, never fatal. */
export function parseRulesConfig(text: string): RulesConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return defaultRulesConfig();
  }
  if (!isRecord(raw)) return defaultRulesConfig();

  const exclude_paths = Array.isArray(raw.exclude_paths)
    ? raw.exclude_paths.filter((p): p is string => typeof p === "string")
    : [];

  // `custom_scanners` is the legacy key (it was never read before 1.0); accept
  // it, with `scanners` winning per scanner when both are present.
  const scanners: Record<string, ScannerConfig> = {};
  for (const key of ["custom_scanners", "scanners"] as const) {
    const block = raw[key];
    if (!isRecord(block)) continue;
    for (const [name, value] of Object.entries(block)) {
      scanners[name] = parseScannerConfig(value);
    }
  }

  return { exclude_paths, scanners };
}

/** The config read from a scan root, and what was wrong with the file. */
export type LoadedRules = {
  config: RulesConfig;
  /** The file exists but could not be used at all, so the defaults apply. */
  invalid?: true;
  /** Problems to show the operator, naming the file. */
  warnings: string[];
};

const TOP_LEVEL_KEYS = ["$schema", "exclude_paths", "scanners", "custom_scanners"];

/** Names in the file that nothing reads: usually a typo that silently changes the scan. */
function unknownNames(raw: Record<string, unknown>, knownScanners: readonly string[]): string[] {
  const scanners = [raw.scanners, raw.custom_scanners].filter(isRecord).flatMap((block) => Object.keys(block));
  return [
    ...Object.keys(raw).filter((key) => !TOP_LEVEL_KEYS.includes(key)),
    ...scanners.filter((name) => !knownScanners.includes(name)),
  ];
}

/** Loads `aegis-rules.json` from a scan root; defaults when absent, defaults plus a warning when unusable. */
export async function loadRulesConfig(root: string, knownScanners: readonly string[]): Promise<LoadedRules> {
  const unusable = (why: string): LoadedRules => ({
    config: defaultRulesConfig(),
    invalid: true,
    warnings: [`${RULES_CONFIG_FILENAME} was ignored and the defaults were used: ${why}`],
  });
  let text: string;
  try {
    text = await readRepoFile(root, RULES_CONFIG_FILENAME);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { config: defaultRulesConfig(), warnings: [] };
    return unusable(error instanceof Error ? error.message : String(error));
  }
  let raw: unknown;
  try {
    raw = JSON.parse(text);
  } catch {
    return unusable("it is not valid JSON");
  }
  if (!isRecord(raw)) return unusable("it is not a JSON object");
  const unknown = unknownNames(raw, knownScanners);
  return {
    config: parseRulesConfig(text),
    warnings: unknown.length > 0 ? [`${RULES_CONFIG_FILENAME} has names Aegis does not know, which have no effect: ${unknown.join(", ")}`] : [],
  };
}

// ---------------------------------------------------------------------------
// Scanner selection
// ---------------------------------------------------------------------------

export type ScannerSelection = {
  /** Explicit allowlist from `--scanners`; empty means "all". */
  only: string[];
  /** Names from `--scanner-disable`. */
  disabled: string[];
  /** `--scanner-enable-all` overrides config-level `enabled: false`. */
  enableAll: boolean;
};

export function emptySelection(): ScannerSelection {
  return { only: [], disabled: [], enableAll: false };
}

/**
 * Resolves whether a scanner (external tool or built-in family) runs, given
 * CLI selection and file config.
 * Precedence: `--scanner-disable` > `--scanners` > `--scanner-enable-all` >
 * config `enabled` > default on. CLI beats file so an operator can always
 * override a checked-in config without editing the repo.
 */
export function isScannerEnabled(
  name: string,
  selection: ScannerSelection,
  config: RulesConfig,
): boolean {
  if (selection.disabled.includes(name)) return false;
  if (selection.only.length > 0) return selection.only.includes(name);
  if (selection.enableAll) return true;
  return config.scanners[name]?.enabled !== false;
}

/**
 * Why `name` is not running, naming the switch that turned it off: the
 * `--scanner-disable` flag, a `--scanners` list without it, or the target's
 * `aegis-rules.json` (only possible when that file was honoured).
 */
export function disabledReason(name: string, selection: ScannerSelection, config: RulesConfig): string {
  if (selection.disabled.includes(name)) return "disabled by --scanner-disable";
  if (selection.only.length > 0 && !selection.only.includes(name)) {
    return `not selected: --scanners lists only ${selection.only.join(", ")}`;
  }
  if (config.scanners[name]?.enabled === false) return "disabled by the target's aegis-rules.json";
  return "disabled";
}

/** Built-in families left enabled after selection + config are applied. */
export function enabledBuiltins(
  selection: ScannerSelection,
  config: RulesConfig,
): BuiltinScannerName[] {
  return BUILTIN_SCANNERS.filter((name) => isScannerEnabled(name, selection, config));
}

/** Severity override for a scanner, when the config pins one. */
export function severityOverride(name: string, config: RulesConfig): Severity | undefined {
  return config.scanners[name]?.severity;
}

/** Entropy-gate override for a scanner, when the config sets one. */
export function entropyOverride(name: string, config: RulesConfig): number | undefined {
  return config.scanners[name]?.entropy_threshold;
}
