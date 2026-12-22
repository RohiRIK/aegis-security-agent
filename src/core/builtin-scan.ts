import { likelyFalsePositive } from "./fp-hints.ts";
import crypto from "node:crypto";
import { readdir, readFile, stat } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";

import { runGit } from "../lib/git.ts";
import { readRepoFile } from "../lib/repo-file.ts";
import { agentConfigKind, scanAgentConfig, scanHookScript, type AgentConfigScanOptions } from "./agent-config.ts";
import type { Severity, NormalizedFinding } from "./findings.ts";
import {
  BUILTIN_SCANNERS,
  detectLanguage,
  fileGatePasses,
  IGNORE_MARKER,
  looksLikePlaceholder,
  PATH_RULE_EXCLUDE,
  PATH_RULES,
  PATTERN_RULES,
  ruleAppliesTo,
  shannonEntropy,
  scriptsObjectLines,
  skipsCommentLine,
  type BuiltinScannerName,
  type PatternRule,
} from "./patterns.ts";
import { taxonomyFor } from "./rule-taxonomy.ts";

/**
 * Regex-based scanners that run in-process — no external binary, no network.
 * They complement the external scanners: TruffleHog verifies live credentials,
 * Semgrep does dataflow, and these catch shapes neither ships a rule for.
 *
 * SECRET-HANDLING INVARIANT: a matched value never leaves this module. Findings
 * carry the rule title and a file:line, never the text that matched. The
 * matched string is used only for entropy/placeholder gating and is then
 * dropped. `builtin-scan.test.ts` asserts this end to end.
 */

export type BuiltinScanOptions = {
  /** Allow inline rule suppressions (default true). */
  useInlineIgnores?: boolean;
  /** Files larger than this are skipped outright (default 2 MiB). */
  maxFileBytes?: number;
  /** Lines longer than this are skipped (minified bundles) (default 2000). */
  maxLineLength?: number;
  /** Cap per rule per file, so one generated file cannot flood the report. */
  maxMatchesPerRulePerFile?: number;
  /** Global cap across the whole walk (default 2000). */
  maxFindings?: number;
  /** Rule families to run. Omitted ⇒ every family. */
  scanners?: BuiltinScannerName[];
  /** Extra gitignore-style excludes, from `aegis-rules.json`. */
  extraIgnorePatterns?: string[];
  /** Pins every finding from a family to a fixed severity. */
  severityOverrides?: Partial<Record<BuiltinScannerName, Severity>>;
  /** Replaces the per-rule entropy gate for a family. */
  entropyOverrides?: Partial<Record<BuiltinScannerName, number>>;
  /**
   * Read the target's own `.aegisignore` and `.gitignore` (default true). Off
   * for an untrusted clone or `--ignore-target-config`: the files are written
   * by whoever owns the scanned tree and could otherwise hide files from the
   * scan.
   */
  useTargetIgnoreFile?: boolean;
  /**
   * Scan only these paths (relative to the root, `/`-separated), e.g. the files
   * `aegis scan --diff` found changed. Every other filter still applies, and
   * directories that hold none of them are not walked.
   */
  onlyFiles?: string[];
};

const DEFAULTS = {
  maxFileBytes: 2 * 1024 * 1024,
  maxLineLength: 2000,
  maxMatchesPerRulePerFile: 5,
  maxFindings: 2000,
} as const;

/** Default cap on reported matches per rule per file (also named in the scan warning). */
export const MAX_MATCHES_PER_RULE_PER_FILE = DEFAULTS.maxMatchesPerRulePerFile;

/** Default global cap on built-in findings across a walk. */
export const MAX_BUILTIN_FINDINGS = DEFAULTS.maxFindings;

/** A rule that hit the per-file cap: how many further matches were not reported. */
export type CappedMatches = { ruleId: string; file: string; omitted: number };

/** Directories never worth scanning: vendored code, build output, VCS metadata. */
export const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  ".aegis",
  ".venv",
  "venv",
  "env",
  "node_modules",
  "bower_components",
  "vendor",
  "site-packages",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  ".ruff_cache",
  ".tox",
  "dist",
  "build",
  "out",
  "target",
  "coverage",
  ".next",
  ".nuxt",
  ".svelte-kit",
  ".turbo",
  ".cache",
  ".gradle",
  ".terraform",
  "Pods",
  "binaries",
]);

/**
 * Binary / media / archive extensions — no text to match against. `svg` is
 * deliberately absent: it is XML, and it can carry `<script>`, data URIs and
 * embedded credentials that a reviewer would want reported.
 */
const SKIP_EXTENSIONS = new Set([
  "png", "jpg", "jpeg", "gif", "bmp", "ico", "webp", "avif", "tiff",
  "pdf", "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "war",
  "woff", "woff2", "ttf", "eot", "otf",
  "mp3", "mp4", "wav", "mov", "avi", "mkv", "webm", "flac", "ogg",
  "so", "dylib", "dll", "exe", "bin", "o", "a", "class", "wasm", "pyc", "pyo", "node",
  "db", "sqlite", "sqlite3", "parquet", "pack", "idx", "lockb",
]);

/** Lockfiles: machine-generated dependency graphs, all noise for these rules. */
const SKIP_FILENAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lock",
  "bun.lockb",
  "Cargo.lock",
  "poetry.lock",
  "Gemfile.lock",
  "composer.lock",
  "go.sum",
  "Pipfile.lock",
]);

function extensionOf(name: string): string {
  const dot = name.lastIndexOf(".");
  return dot > 0 ? name.slice(dot + 1).toLowerCase() : "";
}

function isMinified(name: string): boolean {
  return /\.min\.(?:js|css|mjs)$/i.test(name) || /\.bundle\.js$/i.test(name);
}

function fingerprint(parts: string[]): string {
  return crypto.createHash("sha256").update(parts.join(":")).digest("hex").slice(0, 12);
}

// ---------------------------------------------------------------------------
// Ignore files
// ---------------------------------------------------------------------------

/** One compiled ignore line: a path matcher and whether it re-includes (`!`). */
export type IgnoreRule = { re: RegExp; negate: boolean };

/**
 * Compiles gitignore-style lines into ordered rules. Supports comments, plain
 * names, directory prefixes, `?`, `*`, `**`, a leading `/` (anchored to the
 * root) and `!` negation — not the full gitignore grammar; anything
 * unsupported is treated literally. Use {@link isIgnoredBy} to evaluate them:
 * the last matching rule wins, as in git.
 *
 * Globs and regex metacharacters are translated in a single pass: a two-step
 * escape-then-substitute would have to smuggle the glob placeholders through
 * `String.replace`, where `$` sequences in the replacement string are
 * themselves interpreted.
 */
export function compileIgnoreRules(text: string): IgnoreRule[] {
  const rules: IgnoreRule[] = [];
  for (const raw of text.split("\n")) {
    let line = raw.trim();
    if (line.length === 0 || line.startsWith("#")) continue;
    const negate = line.startsWith("!");
    if (negate) line = line.slice(1);
    const anchored = line.startsWith("/");
    // A trailing `/**` is redundant: the emitted suffix already matches both the
    // path itself and everything below it.
    const body = line.replace(/^\/+/, "").replace(/\/+$/, "").replace(/\/\*\*$/, "");
    if (body.length === 0) continue;
    const resolved = body.replace(/\*\*\/|\*\*|[*?]|[.+^${}()|[\]\\]/g, (token) => {
      switch (token) {
        case "**/": return "(?:[^/]+/)*"; // zero or more directories
        case "**": return ".*";
        case "*": return "[^/]*";
        case "?": return "[^/]";
        default: return `\\${token}`;
      }
    });
    // Match the path itself, anything under it, or (unless the line starts with
    // `/`, which pins it to the root) the same name at any depth.
    rules.push({ re: new RegExp(`${anchored ? "^" : "(?:^|/)"}${resolved}(?:/|$)`), negate });
  }
  return rules;
}

/** True when the last rule that matches `rel` is not a negation. */
export function isIgnoredBy(rules: IgnoreRule[], rel: string): boolean {
  let ignored = false;
  for (const rule of rules) {
    if (rule.re.test(rel)) ignored = !rule.negate;
  }
  return ignored;
}

/**
 * Compiles gitignore-style lines into plain exclusion matchers (negations are
 * dropped). Used where a list can only exclude, such as `exclude_paths`.
 */
export function compileIgnorePatterns(text: string): RegExp[] {
  return compileIgnoreRules(text).filter((rule) => !rule.negate).map((rule) => rule.re);
}

/**
 * Builds a predicate reporting whether a scanner-reported path is covered by
 * `patterns`. The built-in walker skips ignored files before reading them, but
 * the external scanners (Semgrep, TruffleHog, gitleaks, …) have no knowledge of
 * `exclude_paths` and report absolute paths, so their findings are filtered
 * after the fact against the same rules.
 */
export function createPathExcluder(root: string, patterns: string[]): (file?: string) => boolean {
  const ignore = compileIgnorePatterns(patterns.join("\n"));
  if (ignore.length === 0) return () => false;
  return (file?: string) => {
    if (!file) return false;
    const rel = (isAbsolute(file) ? relative(root, file) : file).split(sep).join("/");
    // Paths outside the scan root are never matched by root-relative rules.
    if (rel.length === 0 || rel === ".." || rel.startsWith("../")) return false;
    return ignore.some((re) => re.test(rel));
  };
}

/** Rules from one ignore file or list, and whether git-tracked paths escape them. */
type IgnoreSource = { rules: IgnoreRule[]; tracked?: TrackedPaths };

/** Files git tracks under the scan root, plus every directory that contains one. */
type TrackedPaths = { files: Set<string>; dirs: Set<string> };

/**
 * `git ls-files` for the scan root, or undefined when it is not a git checkout
 * (or git is missing). Only called for a trusted local target, and always
 * through {@link runGit}, so the repo's `.git/config` cannot run an fsmonitor
 * helper or a hook.
 */
async function listTrackedPaths(root: string): Promise<TrackedPaths | undefined> {
  try {
    const result = await runGit(["-C", root, "ls-files", "-z"]);
    if (result.exitCode !== 0 || result.stdout.length === 0) return undefined;
    const files = new Set<string>();
    const dirs = new Set<string>();
    for (const path of result.stdout.split("\0")) {
      if (path.length === 0) continue;
      files.add(path);
      for (let i = path.indexOf("/"); i !== -1; i = path.indexOf("/", i + 1)) dirs.add(path.slice(0, i));
    }
    return { files, dirs };
  } catch {
    return undefined;
  }
}

/** True when `source` hides `rel` (a file, or a directory when `isDir`). */
function hides(source: IgnoreSource, rel: string, isDir: boolean): boolean {
  if (!isIgnoredBy(source.rules, rel)) return false;
  // Like git, `.gitignore` never hides a file git tracks: a force-added file, or
  // a repo whose allowlist `.gitignore` (`/*` then `!/src/`) leaves most of the
  // tree "ignored" while it is all committed.
  if (source.tracked) return !(isDir ? source.tracked.dirs.has(rel) : source.tracked.files.has(rel));
  return true;
}

/**
 * Ignore sources, each evaluated on its own (a `!` in `.gitignore` must never
 * re-include what `exclude_paths` or `.aegisignore` excluded). A path is hidden
 * when any source hides it.
 */
async function readIgnoreSources(root: string, extra?: string[], useTargetFiles = true): Promise<IgnoreSource[]> {
  const sources: IgnoreSource[] = [];
  if (extra?.length) sources.push({ rules: compileIgnoreRules(extra.join("\n")) });
  if (!useTargetFiles) return sources;
  for (const name of [".aegisignore", ".gitignore"]) {
    try {
      const rules = compileIgnoreRules(await readRepoFile(root, name));
      if (rules.length === 0) continue;
      sources.push({ rules, tracked: name === ".gitignore" ? await listTrackedPaths(root) : undefined });
    } catch {
      // absent or unreadable — nothing to add
    }
  }
  return sources;
}

// ---------------------------------------------------------------------------
// Content matching
// ---------------------------------------------------------------------------

function matchValue(match: RegExpExecArray): string {
  return match[1] ?? match[0];
}

/** True when the rule should reject this match (path, entropy, placeholder). */
function rejects(
  rule: PatternRule,
  value: string,
  line: string,
  path: string,
  entropyGate?: number,
  inScripts = false,
  content = "",
): boolean {
  if (rule.pathExcludes?.test(path)) return true;
  if (rule.lineExcludes?.test(line)) return true;
  if (rule.rejectInFile?.(line, content)) return true;
  if (skipsCommentLine(rule, line, path, inScripts)) return true;
  // A configured gate replaces the rule default only where the rule has one;
  // rules without an entropy gate are shape-exact and must not gain one.
  const minEntropy = rule.minEntropy != null ? (entropyGate ?? rule.minEntropy) : undefined;
  if (minEntropy != null && shannonEntropy(value) < minEntropy && !rule.skipEntropyIf?.(value)) return true;
  // Placeholder screening applies to secrets only: a "sample" IP or an
  // "example" MD5 call is still a real finding.
  if (rule.scanner === "gitleaks-replacement" && (looksLikePlaceholder(value) || looksLikePlaceholder(line))) {
    return true;
  }
  return false;
}

const RULES_BY_SCANNER: Record<BuiltinScannerName, PatternRule[]> = Object.fromEntries(
  BUILTIN_SCANNERS.map((scanner) => [scanner, PATTERN_RULES.filter((r) => r.scanner === scanner)]),
) as Record<BuiltinScannerName, PatternRule[]>;

/** Accumulates per-family match time so each scanner reports its own duration. */
export type ScannerTimings = Map<BuiltinScannerName, number>;

/**
 * Applies every content rule to one file's text. `path` is used for the finding
 * location and fingerprint only — it is not read from disk here, which keeps
 * this function pure and directly testable.
 *
 * Iterates family-outer / line-inner so each rule family can be timed with two
 * clock reads per file instead of one per rule per line.
 */
export function scanContent(
  path: string,
  content: string,
  options?: BuiltinScanOptions,
  timings?: ScannerTimings,
  capped?: CappedMatches[],
): NormalizedFinding[] {
  const maxLineLength = options?.maxLineLength ?? DEFAULTS.maxLineLength;
  const maxPerRule = options?.maxMatchesPerRulePerFile ?? DEFAULTS.maxMatchesPerRulePerFile;

  const findings: NormalizedFinding[] = [];
  const perRuleCount = new Map<string, number>();
  // Matches past the cap are still counted (not reported), so the scan can say so.
  const omittedByRule = new Map<string, number>();
  const lines = content.split("\n");
  // Language gates the tagged rules: Python sinks must not fire on TypeScript,
  // and PowerShell cmdlet names are ordinary words in prose.
  const language = detectLanguage(path, lines[0]);
  // Inside a package.json `scripts` object every value is a command, prose-looking key or not.
  const scriptLines = /\.json$/i.test(path) ? scriptsObjectLines(lines) : undefined;

  for (const scanner of options?.scanners ?? BUILTIN_SCANNERS) {
    // Structural families (agent-config) run in scanAgentConfigFile, not here.
    if (RULES_BY_SCANNER[scanner].length === 0) continue;
    const startedAt = timings ? performance.now() : 0;
    // File-level gates (`requiresInFile` / `unlessInFile`) are checked once per file.
    const rules = RULES_BY_SCANNER[scanner].filter(
      (rule) => ruleAppliesTo(rule, language) && fileGatePasses(rule, content),
    );
    const entropyGate = options?.entropyOverrides?.[scanner];
    const severityPin = options?.severityOverrides?.[scanner];

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i] as string;
      if (line.length === 0 || line.length > maxLineLength) continue;
      if (options?.useInlineIgnores !== false && line.includes(IGNORE_MARKER)) continue;

      for (const rule of rules) {
        rule.regex.lastIndex = 0;
        let match: RegExpExecArray | null;
        while ((match = rule.regex.exec(line)) !== null) {
          // Zero-width match guard — advance or exec() spins forever.
          if (match[0].length === 0) rule.regex.lastIndex++;

          const value = matchValue(match);
          const matched = rejects(rule, value, line, path, entropyGate, scriptLines?.[i] ?? false, content)
            ? null
            : rule.classify
              ? rule.classify(value)
              : rule.severity;
          // A pinned severity still respects classify() dropping a match.
          const severity = matched === null ? null : (severityPin ?? matched);

          if (severity !== null) {
            const ruleId = `${rule.scanner}/${rule.id}`;
            if ((perRuleCount.get(rule.id) ?? 0) >= maxPerRule) {
              omittedByRule.set(ruleId, (omittedByRule.get(ruleId) ?? 0) + 1);
              continue;
            }
            findings.push({
              scanner: rule.scanner,
              ruleId,
              // Title only — the matched text is intentionally never included.
              message: rule.title,
              severity,
              location: { file: path, startLine: i + 1 },
              fingerprint: fingerprint([rule.scanner, ruleId, path, String(i + 1)]),
              // In-memory only (never serialized): lets the cross-tool dedupe tell two
              // different credentials on nearby lines apart. The private-key block rule
              // matches only the BEGIN header, not the secret itself, so it carries none.
              // CWE / OWASP from the rule taxonomy. Every secret-family rule maps to
              // CWE-798, which lets path context and the cross-tool de-duplication
              // treat it as a secret; other CWEs let a hit merge with Semgrep's.
              ...taxonomyFor(ruleId),
              ...(rule.scanner === "gitleaks-replacement" && rule.id !== "private-key-block" && value.length > 0
                ? { secretHash: crypto.createHash("sha256").update(value).digest("hex") }
                : {}),
              fix: rule.fix,
              ...(() => {
                const reason = likelyFalsePositive({ ruleId, value, index: match.index, line, lineNo: i, lines });
                return reason ? { likelyFalsePositive: reason } : {};
              })(),
            });

            const next = (perRuleCount.get(rule.id) ?? 0) + 1;
            perRuleCount.set(rule.id, next);
          }
        }
      }
    }

    if (timings) {
      timings.set(scanner, (timings.get(scanner) ?? 0) + (performance.now() - startedAt));
    }
  }

  if (capped) {
    for (const [ruleId, omitted] of omittedByRule) capped.push({ ruleId, file: path, omitted });
  }
  return findings;
}

/**
 * Runs the `agent-config` family on one file when it is an agent configuration
 * file (or, with `asHookScript`, a script one of them runs). Pure, like
 * {@link scanContent}: `path` locates findings and is not read.
 */
export function scanAgentConfigFile(
  path: string,
  content: string,
  options?: BuiltinScanOptions,
  timings?: ScannerTimings,
  capped?: CappedMatches[],
  asHookScript = false,
): { findings: NormalizedFinding[]; scripts: string[] } {
  if (options?.scanners && !options.scanners.includes("agent-config")) return { findings: [], scripts: [] };
  if (!asHookScript && !agentConfigKind(path, content)) return { findings: [], scripts: [] };
  const startedAt = timings ? performance.now() : 0;
  const scanOptions: AgentConfigScanOptions = {
    severityPin: options?.severityOverrides?.["agent-config"],
    useInlineIgnores: options?.useInlineIgnores,
    maxMatchesPerRulePerFile: options?.maxMatchesPerRulePerFile ?? DEFAULTS.maxMatchesPerRulePerFile,
    onCapped: (ruleId, omitted) => capped?.push({ ruleId, file: path, omitted }),
  };
  const result = asHookScript
    ? { findings: scanHookScript(path, content, scanOptions), scripts: [] }
    : scanAgentConfig(path, content, scanOptions);
  if (timings) timings.set("agent-config", (timings.get("agent-config") ?? 0) + (performance.now() - startedAt));
  return result;
}

/** Applies path-shape rules (committed key files, env files, credential dumps). */
export function scanPath(path: string): NormalizedFinding[] {
  if (PATH_RULE_EXCLUDE.test(path)) return [];
  const findings: NormalizedFinding[] = [];
  for (const rule of PATH_RULES) {
    rule.regex.lastIndex = 0;
    if (!rule.regex.test(path)) continue;
    const ruleId = `${rule.scanner}/${rule.id}`;
    findings.push({
      scanner: rule.scanner,
      ruleId,
      message: rule.title,
      severity: rule.severity,
      location: { file: path },
      fingerprint: fingerprint([rule.scanner, ruleId, path]),
      ...taxonomyFor(ruleId),
      fix: rule.fix,
    });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// Walk
// ---------------------------------------------------------------------------

export type BuiltinScanOutcome = {
  findings: NormalizedFinding[];
  filesScanned: number;
  /** Files and directories hidden by ignore rules (`exclude_paths`, `.aegisignore`, `.gitignore`). */
  ignoredByRules: number;
  /** Files left out for their size (over `maxFileBytes`). */
  skippedOversized: number;
  /** Files left out as binary: a binary/media/archive extension, or a NUL byte in the content. */
  skippedBinary: number;
  /** Files left out as generated or unfollowable: lockfiles, minified bundles, symlinks. */
  skippedOther: number;
  /** Lines the content rules did not read because they are over `maxLineLength`. */
  skippedLongLines: number;
  /** Vendored and build directories (`SKIP_DIRS`) that were not walked, version-control metadata aside. */
  skippedDirs: number;
  truncated: boolean;
  /** Rules that hit the per-file match cap, with the matches left out. */
  capped: CappedMatches[];
  durationMs: number;
  /** Match time attributable to each rule family (excludes the shared I/O). */
  durationByScanner: Record<BuiltinScannerName, number>;
};

type Collected = { files: string[]; ignored: number; oversized: number; binary: number; other: number; skippedDirs: number };

/** The listed files and every directory that leads to one, for a walk limited to them. */
function onlySet(paths: string[]): { files: Set<string>; dirs: Set<string> } {
  const files = new Set<string>();
  const dirs = new Set<string>();
  for (const raw of paths) {
    const path = raw.split(sep).join("/").replace(/^\.\//, "");
    if (path.length === 0) continue;
    files.add(path);
    for (let i = path.indexOf("/"); i !== -1; i = path.indexOf("/", i + 1)) dirs.add(path.slice(0, i));
  }
  return { files, dirs };
}

async function collectFiles(
  root: string,
  ignore: IgnoreSource[],
  maxFileBytes: number,
  onlyFiles?: string[],
): Promise<Collected> {
  const files: string[] = [];
  let ignored = 0;
  let oversized = 0;
  let binary = 0;
  let other = 0;
  let skippedDirs = 0;
  const only = onlyFiles ? onlySet(onlyFiles) : undefined;
  const queue: string[] = [root];

  while (queue.length > 0) {
    const dir = queue.pop() as string;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      continue; // unreadable directory — skip, never abort the scan
    }

    for (const entry of entries) {
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join("/");
      if (rel.length === 0) continue;
      // A limited walk (diff mode) counts only what it was asked about.
      if (only && !(entry.isDirectory() ? only.dirs.has(rel) : only.files.has(rel))) continue;
      if (ignore.some((source) => hides(source, rel, entry.isDirectory()))) {
        ignored++;
        continue;
      }

      // Symlinks are never followed: they can leave the target root entirely
      // and can form cycles. isDirectory() is false for links, so an explicit
      // check is required.
      if (entry.isSymbolicLink()) {
        other++;
        continue;
      }

      if (entry.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          if (entry.name !== ".git" && entry.name !== ".aegis") skippedDirs++;
          continue;
        }
        queue.push(full);
        continue;
      }
      if (!entry.isFile()) continue;
      if (SKIP_FILENAMES.has(entry.name) || isMinified(entry.name)) {
        other++;
        continue;
      }
      if (SKIP_EXTENSIONS.has(extensionOf(entry.name))) {
        binary++;
        continue;
      }

      try {
        if ((await stat(full)).size > maxFileBytes) {
          oversized++;
          continue;
        }
      } catch {
        continue;
      }
      files.push(full);
    }
  }

  return { files: files.sort(), ignored, oversized, binary, other, skippedDirs };
}

function countLongLines(content: string, max: number): number {
  let count = 0;
  for (let start = 0; start < content.length; ) {
    const newline = content.indexOf("\n", start);
    const end = newline === -1 ? content.length : newline;
    if (end - start > max) count++;
    start = end + 1;
  }
  return count;
}

/**
 * Runs every built-in rule family over `root` in a single filesystem pass.
 * Never throws: unreadable files and directories are skipped.
 */
export async function runBuiltinScan(root: string, options?: BuiltinScanOptions): Promise<BuiltinScanOutcome> {
  const startedAt = performance.now();
  const maxFileBytes = options?.maxFileBytes ?? DEFAULTS.maxFileBytes;
  const maxFindings = options?.maxFindings ?? DEFAULTS.maxFindings;

  const ignore = await readIgnoreSources(root, options?.extraIgnorePatterns, options?.useTargetIgnoreFile ?? true);
  const { files, ignored, oversized, binary, other, skippedDirs } = await collectFiles(root, ignore, maxFileBytes, options?.onlyFiles);
  let binaryByContent = 0;
  let longLines = 0;

  const findings: NormalizedFinding[] = [];
  const timings: ScannerTimings = new Map();
  const capped: CappedMatches[] = [];
  let filesScanned = 0;
  let truncated = false;
  const hookScripts = new Set<string>();

  for (const full of files) {
    if (findings.length >= maxFindings) {
      truncated = true;
      break;
    }
    const rel = relative(root, full).split(sep).join("/");

    findings.push(...scanPath(rel));

    let content: string;
    try {
      content = await readFile(full, "utf8");
    } catch {
      continue;
    }
    // NUL byte ⇒ binary despite a text-looking extension.
    if (content.includes("\u0000")) {
      binaryByContent++;
      continue;
    }

    filesScanned++;
    longLines += countLongLines(content, options?.maxLineLength ?? DEFAULTS.maxLineLength);
    findings.push(...scanContent(rel, content, options, timings, capped));
    const agent = scanAgentConfigFile(rel, content, options, timings, capped);
    findings.push(...agent.findings);
    for (const script of agent.scripts) hookScripts.add(script);
  }

  // Scripts that agent hooks run (`${CLAUDE_PLUGIN_ROOT}/scripts/x.sh`) get the
  // agent-config command checks too — only ones the walk itself reached, so
  // ignore rules and the skip lists still apply.
  const walked = new Set(files.map((full) => relative(root, full).split(sep).join("/")));
  for (const script of [...hookScripts].sort()) {
    if (truncated || findings.length >= maxFindings) break;
    if (!walked.has(script) || agentConfigKind(script)) continue;
    let content: string;
    try {
      content = await readFile(join(root, script), "utf8");
    } catch {
      continue;
    }
    if (content.includes("\u0000")) continue;
    findings.push(...scanAgentConfigFile(script, content, options, timings, capped, true).findings);
  }

  return {
    findings: findings.slice(0, maxFindings),
    filesScanned,
    ignoredByRules: ignored,
    skippedOversized: oversized,
    skippedBinary: binary + binaryByContent,
    skippedOther: other,
    skippedLongLines: longLines,
    skippedDirs,
    truncated: truncated || findings.length > maxFindings,
    capped,
    durationMs: performance.now() - startedAt,
    durationByScanner: Object.fromEntries(
      (options?.scanners ?? BUILTIN_SCANNERS).map((s) => [s, timings.get(s) ?? 0]),
    ) as Record<BuiltinScannerName, number>,
  };
}

/** Splits a builtin outcome into per-family finding lists, preserving order. */
export function groupByScanner(
  findings: NormalizedFinding[],
): Record<BuiltinScannerName, NormalizedFinding[]> {
  const grouped = Object.fromEntries(BUILTIN_SCANNERS.map((s) => [s, [] as NormalizedFinding[]])) as Record<
    BuiltinScannerName,
    NormalizedFinding[]
  >;
  for (const finding of findings) {
    const bucket = grouped[finding.scanner as BuiltinScannerName];
    if (bucket) bucket.push(finding);
  }
  return grouped;
}
