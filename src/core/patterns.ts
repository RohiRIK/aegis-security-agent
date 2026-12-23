import type { Severity, InternalScannerName } from "./findings.ts";
import { AGENT_CONFIG_RULES } from "./agent-config-rules.ts";
import { DOC_PATH, EXAMPLE_PATH, TEST_PATH } from "./path-context.ts";

/**
 * Built-in regex scanners. Each family is surfaced as its own scanner in the
 * report so a reader can tell *which* analysis produced a finding.
 *
 * SECRET-HANDLING INVARIANT: nothing in this module ever copies a matched
 * value into a rule title, a message, or a finding. Rules describe the *shape*
 * of what they matched; the matched text stays in the scanner's local scope and
 * is discarded. See `builtin-scan.ts` and its redaction tests.
 */
export type BuiltinScannerName = InternalScannerName;

export const BUILTIN_SCANNERS: BuiltinScannerName[] = [
  "gitleaks-replacement",
  "custom-patterns",
  "path-traversal",
  "hardcoded-ip",
  "weak-crypto",
  "network-exposure",
  "agent-config",
];

/**
 * Source language a rule applies to. Untagged rules (and rules tagged `any`)
 * run against every file; tagged rules only run when the file's language
 * matches, which keeps Python sinks from firing on TypeScript and vice versa.
 */
export type Language = "javascript" | "python" | "powershell" | "shell" | "go" | "any";

const EXTENSION_LANGUAGE: Record<string, Language> = {
  js: "javascript", jsx: "javascript", mjs: "javascript", cjs: "javascript",
  ts: "javascript", tsx: "javascript", mts: "javascript", cts: "javascript",
  vue: "javascript", svelte: "javascript",
  py: "python", pyw: "python", pyi: "python",
  ps1: "powershell", psm1: "powershell", psd1: "powershell",
  sh: "shell", bash: "shell", zsh: "shell", ksh: "shell",
  go: "go",
};

const SHEBANG_LANGUAGE: [RegExp, Language][] = [
  [/^#!.*\b(?:python[\d.]*)\b/, "python"],
  [/^#!.*\b(?:bash|sh|zsh|ksh|dash)\b/, "shell"],
  [/^#!.*\b(?:node|bun|deno)\b/, "javascript"],
  [/^#!.*\bpwsh\b/, "powershell"],
];

/**
 * Resolves a file's language from its extension, falling back to the shebang
 * for extensionless executables. Unknown files resolve to `any`, which runs
 * only the language-agnostic rules.
 */
export function detectLanguage(path: string, firstLine?: string): Language {
  const dot = path.lastIndexOf(".");
  const slash = path.lastIndexOf("/");
  if (dot > slash + 1) {
    const byExtension = EXTENSION_LANGUAGE[path.slice(dot + 1).toLowerCase()];
    if (byExtension) return byExtension;
  }
  if (firstLine?.startsWith("#!")) {
    for (const [pattern, language] of SHEBANG_LANGUAGE) {
      if (pattern.test(firstLine)) return language;
    }
  }
  return "any";
}

export type PatternRule = {
  scanner: BuiltinScannerName;
  /** Stable id; the finding's ruleId is `<scanner>/<id>`. */
  id: string;
  /** Human-readable description of the *shape* matched — never the match. */
  title: string;
  severity: Severity;
  /** Always constructed with the `g` flag; `lastIndex` is reset before use. */
  regex: RegExp;
  /** Remediation guidance rendered in the report's Fix Guide column. */
  fix: string;
  /** Languages this rule applies to. Omitted ⇒ every file. */
  languages?: Language[];
  /** Minimum Shannon entropy (bits/char) of capture group 1, when present. */
  minEntropy?: number;
  /** When this returns true, {@link minEntropy} is not applied to the value. */
  skipEntropyIf?: (value: string) => boolean;
  /** Rejects a match when the surrounding line matches (false-positive guard). */
  lineExcludes?: RegExp;
  /** Rejects a match when the *file path* matches — tests, fixtures, examples. */
  pathExcludes?: RegExp;
  /** The rule runs only on files whose path matches (`.env`, YAML). */
  pathIncludes?: RegExp;
  /**
   * Rejects a match after looking at the whole file, for a sink whose input is
   * named on the line but defined elsewhere (`__html: themeScript`, with
   * `const themeScript = "..."` above). Return true to drop the match.
   */
  rejectInFile?: (line: string, content: string) => boolean;
  /** Re-classifies (or drops, via null) a match at scan time. */
  classify?: (match: string) => Severity | null;
  /**
   * Skip a match on a line that is only a comment (`//`, `*`, `#`, `<!--`) or
   * a JSON prose field (`"comment": …`). Such a line cannot run, so a command
   * it quotes (`rm -rf /`) is documentation. Not applied in prose documents
   * (see `DOC_PATH`): those are marked `context: docs` instead of skipped.
   */
  skipCommentLines?: boolean;
  /**
   * File-level gate: the rule runs on a file only when the *whole content*
   * matches. For misconfigurations whose two halves usually sit on different
   * lines (a wildcard CORS origin and `credentials: true` in the same options
   * object). Never global, so `test()` carries no `lastIndex` state.
   */
  requiresInFile?: RegExp;
  /** File-level gate: the rule does not run on a file whose content matches. */
  unlessInFile?: RegExp;
};

/** True when a rule's file-level gates (`pathIncludes`, `requiresInFile`, `unlessInFile`) let it run on this file. */
export function fileGatePasses(rule: PatternRule, path: string, content: string): boolean {
  if (rule.pathIncludes && !rule.pathIncludes.test(path)) return false;
  if (rule.requiresInFile && !rule.requiresInFile.test(content)) return false;
  if (rule.unlessInFile?.test(content)) return false;
  return true;
}

/** A line that is only a comment (`//`, `/*`, ` * `, `#`, `<!--`). */
const COMMENT_ONLY_RE = /^\s*(?:\/\/|\/\*|\*(?:\s|\/|$)|#(?!!)|<!--)/;

/** A JSON field that holds prose: `"description": …`, `"comment": …`. */
const JSON_PROSE_RE = /^\s*"(?:comment|\$comment|_comment|description)"\s*:/i;

/**
 * A line that is only a comment, or a JSON field that holds prose. `inScripts`
 * marks a line inside a `"scripts": { … }` object: there every value is a shell
 * command, so a key that merely *looks* like prose (`"description": "rm -rf …"`)
 * still runs and is not skipped.
 */
export function isCommentLine(line: string, inScripts = false): boolean {
  if (COMMENT_ONLY_RE.test(line)) return true;
  return !inScripts && JSON_PROSE_RE.test(line);
}

/**
 * For each line of a JSON file, whether it lies inside a `"scripts"` object
 * (`package.json`, `composer.json`): the opening line, the body and the closing
 * line. Tracks `{`/`}` depth outside strings; JSON strings never span lines.
 */
export function scriptsObjectLines(lines: string[]): boolean[] {
  const result: boolean[] = [];
  let depth = 0;
  let scriptsDepth = -1; // object depth inside `scripts`, or -1 when outside
  for (const line of lines) {
    let inside = scriptsDepth >= 0;
    let i = 0;
    while (i < line.length) {
      const ch = line[i] as string;
      if (ch === '"') {
        let j = i + 1;
        while (j < line.length && line[j] !== '"') j += line[j] === "\\" ? 2 : 1;
        const key = line.slice(i + 1, j);
        const afterKey = line.slice(j + 1);
        if (scriptsDepth < 0 && key === "scripts" && /^\s*:\s*\{/.test(afterKey)) {
          scriptsDepth = depth + 1;
          inside = true;
        }
        i = j + 1;
        continue;
      }
      if (ch === "{") depth++;
      else if (ch === "}") {
        if (scriptsDepth >= 0 && depth === scriptsDepth) scriptsDepth = -1;
        depth--;
      }
      i++;
    }
    result.push(inside);
  }
  return result;
}

/** True when a comment-only line in this file should be skipped (not in prose docs). */
export function skipsCommentLine(rule: PatternRule, line: string, path: string, inScripts = false): boolean {
  return rule.skipCommentLines === true && isCommentLine(line, inScripts) && !DOC_PATH.test(path);
}

/**
 * Test, fixture, QA and example paths (see `core/path-context.ts`). Built-in
 * rules no longer *drop* matches on these paths: every tool's finding there is
 * kept, marked `context: test|example`, and capped at `low` by the
 * orchestrator. Exported for callers that need the combined shape.
 */
export const TEST_OR_EXAMPLE_PATH = new RegExp(`${TEST_PATH.source}|${EXAMPLE_PATH.source}`, "i");

/**
 * Places a security *marker* is narrative rather than actionable: release
 * notes, contributor/security docs, and build output. Matches here are dropped
 * by the rules that opt in (test and example paths are marked, not dropped).
 */
export const DOC_OR_GENERATED_PATH =
  /(?:^|\/)(?:CHANGELOG|CONTRIBUTING|SECURITY|HISTORY|RELEASE[-_]?NOTES)[^/]*$|(?:^|\/)(?:generated|out|dist)\//i;

/** True when a rule should run against a file of this language. */
export function ruleAppliesTo(rule: PatternRule, language: Language): boolean {
  if (!rule.languages || rule.languages.includes("any")) return true;
  return rule.languages.includes(language);
}

// ---------------------------------------------------------------------------
// Entropy + placeholder heuristics
// ---------------------------------------------------------------------------

/** Shannon entropy in bits per character. Empty string is 0. */
export function shannonEntropy(value: string): number {
  if (value.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of value) freq.set(ch, (freq.get(ch) ?? 0) + 1);
  let bits = 0;
  for (const count of freq.values()) {
    const p = count / value.length;
    bits -= p * Math.log2(p);
  }
  return bits;
}

/**
 * True when text looks like a documented placeholder or an *indirect* reference
 * (env var, template variable, CI secret) rather than a literal credential.
 * The `secrets` family applies it to the matched value and to the code around it
 * (see {@link codeAroundValue}).
 */
const PLACEHOLDER_RE =
  /(?:example|placeholder|redacted|dummy|sample|changeme|fake|not[_-]?a[_-]?real|your[_-]?[a-z]*|xxx{2,}|\byyy+\b|<[a-z0-9_ -]+>|\$\{[^}]*\}|\$[A-Z][A-Z0-9_]{2,}|process\.env|import\.meta\.env|os\.environ|os\.getenv|ENV\[|secrets\.[A-Za-z]|vars\.[A-Za-z]|\{\{[^}]*\}\}|0{6,}|1234567|abcdef0)/i;

export function looksLikePlaceholder(text: string): boolean {
  return PLACEHOLDER_RE.test(text);
}

/**
 * Regex source for an environment lookup up to the start of its literal
 * default: `process.env.NAME || "`, `os.getenv("NAME", "`, `${NAME:-`.
 */
function envLookupWithDefault(name: string): string {
  return [
    String.raw`\b(?:process|import\.meta|Bun)\.env(?:\.${name}|\[\s*["']${name}["']\s*\])!?\s*(?:\|\||\?\?)\s*["'\x60]`,
    String.raw`\b(?:os\.environ\.get|os\.getenv|ENV\.fetch)\(\s*["']${name}["']\s*(?:,\s*|\)\s*or\s+)["']`,
    String.raw`\bENV\[\s*["']${name}["']\s*\]\s*\|\|\s*["']`,
    String.raw`\$\{${name}:?-`,
  ].join("|");
}

const ENV_LOOKUP_BEFORE_VALUE_RE = new RegExp(`(?:${envLookupWithDefault(String.raw`\w+`)})$`);

/** Start of a trailing comment. The character before it keeps `https://` and `a#b` out. */
const TRAILING_COMMENT_RE = /[\s;,)}\]](?:\/\/|\/\*|#|--\s)|<!--/;

/**
 * The code on a line around a matched value, for the placeholder check. A
 * comment after the value and an environment lookup the value is the default of
 * are left out: neither makes a literal secret a placeholder. The rest stays,
 * so `EXAMPLE_KEY = "…"` and `user:pass@example.com` still read as examples.
 */
export function codeAroundValue(line: string, start: number, end: number): string {
  const before = line.slice(0, start).replace(ENV_LOOKUP_BEFORE_VALUE_RE, "");
  const after = line.slice(end);
  const comment = after.search(TRAILING_COMMENT_RE);
  return `${before} ${comment === -1 ? after : after.slice(0, comment)}`;
}

/**
 * True when the whole string is a character-set literal (an alphabet or
 * digit run, possibly with a few skipped ambiguous letters such as
 * `abcdefghjkmnpqrstuvwxyz…23456789`). A real random secret that merely
 * contains a short run like `12345` or `ABCDE` is not treated as one.
 */
function isCharacterSetLiteral(value: string): boolean {
  if (value.length < 8 || !/^[A-Za-z0-9]+$/.test(value)) return false;
  if (new Set(value).size < value.length * 0.9) return false;
  let monotonic = 0;
  for (let i = 1; i < value.length; i++) {
    const d = value.charCodeAt(i) - value.charCodeAt(i - 1);
    const prev = value[i - 1]!;
    const next = value[i]!;
    if (d > 0 && d <= 3) monotonic++;
    else if (
      (prev === "z" && next === "A") ||
      (prev === "Z" && (next === "0" || next === "2")) ||
      (prev === "9" && /[A-Za-z]/.test(next))
    ) {
      monotonic++;
    }
  }
  return monotonic / (value.length - 1) >= 0.8;
}

/**
 * True for strings that are high-entropy only because they are long, not
 * because they are random: kebab/snake-case ids (`m365-groups-activity`),
 * lower-case URL paths (`/api/auth/callback`), and character-set literals
 * that spell out an alphabet run (`abcdef…`, `ABCDE…`, `23456…`).
 */
export function looksLikeIdentifier(value: string): boolean {
  // A secret-like path segment (hex / UUID, a mixed-case+digit run, a run that
  // is not words) wins over every shape below, so `/tmp/<hex32>` or
  // `/nix/store/<hex32>-name` is not hidden by the lower-case path check.
  // Assigned to a key-like name, that path therefore reports (a known FP tradeoff).
  if (value.includes("/") && value.split("/").some((seg) => isHighEntropyPathSegment(seg))) return false;
  if (isPublicValue(value)) return true;
  // Every segment must hold a non-hex letter: a UUID or hex key split by
  // dashes (some providers issue UUID API keys) is not an identifier.
  if (/^[a-z0-9]+(?:[-_.][a-z0-9]+)+$/.test(value) && value.split(/[-_.]/).every((seg) => /[g-z]/.test(seg))) {
    return true;
  }
  if (/^\/[a-z0-9_\-./{}:]*$/.test(value)) return true;
  return isFilesystemPath(value) || isCamelIdentifier(value) || isDelimitedName(value) || isCharacterSetLiteral(value);
}

/**
 * Values that are long and random-looking but public by design, so a
 * hard-coded copy is not a leak: an Ethereum address (`0x` + 40 hex; a private
 * key is 64 hex), an IPFS CIDv0 (`Qm…`, a content hash), a Google OAuth client
 * id (`<digits>-<32>.apps.googleusercontent.com`; client ids ship in every web
 * page), and a command-line flag whose value is a number with an optional
 * unit or a boolean (`--max_old_space_size=4096`, `--flag=true`). A flag
 * whose value looks random (`--password=Zq8vT2mKwRnL`) is not public.
 */
export function isPublicValue(value: string): boolean {
  return (
    /^0x[0-9a-fA-F]{40}$/.test(value) ||
    /^Qm[1-9A-HJ-NP-Za-km-z]{44}$/.test(value) ||
    /^\d+-[a-z0-9]{32}\.apps\.googleusercontent\.com$/.test(value) ||
    /^--?[a-z][a-z0-9_-]{2,}=(?:\d{1,10}[kKmMgG]?|true|false)$/i.test(value)
  );
}

/** A reference to a secret kept elsewhere, an encrypted value (SOPS, dotenvx), or a URL. */
const REFERENCE_VALUE_RE = /^(?:ENC\[|(?:encrypted|arn|vault|op|env|secret):|[a-z][a-z0-9+.-]*:\/\/)|\{\{|\$[({]/i;

/** One plain word, as in a translated label (`password: Vergessen?`). */
const SINGLE_WORD_RE = /^[^\p{L}\d]*\p{L}\p{Ll}+[^\p{L}\d]*$/u;

/**
 * True when a value next to a secret-like name reads as the secret itself: not
 * a reference, a word or a name, and it mixes at least two of lower case, upper
 * case and digits.
 */
function looksLikeSecretValue(value: string): boolean {
  if (REFERENCE_VALUE_RE.test(value) || SINGLE_WORD_RE.test(value) || looksLikeIdentifier(value)) return false;
  return [/[a-z]/, /[A-Z]/, /\d/].filter((kind) => kind.test(value)).length >= 2;
}

/** Roots of the macOS / Linux filesystem: a value that starts with one is a path. */
const FS_ROOT_RE =
  /^\/(?:Library|Applications|Users|System|Volumes|private|opt|usr|var|etc|bin|sbin|tmp|home|dev|proc|sys|mnt|srv|lib|lib64|root|nix|snap)(?:\/|$)/;

/**
 * True for a filesystem path: an absolute path under a well-known root
 * (`/Library/Developer/CommandLineTools/…`, `/usr/share/fonts/…`), a path whose
 * last segment is a named file (`Config/Widget-Info.plist`, `Sources/App.swift`),
 * a directory (`plugins/mac-network/Sources/MacNetworkUI/`), or a dyld / relative hop (`@executable_path/../Frameworks`, `../../lib`).
 * Slashes in a base64 secret do not look like this: it has no `.ext` tail, no
 * known root and no `..` segment. A high-entropy *segment* (a random key with
 * a `/Users/` prefix, a `.ext` tail, or a `..`) is not a path — see
 * {@link isHighEntropyPathSegment}.
 */
function isFilesystemPath(value: string): boolean {
  if (!/^[A-Za-z0-9_\-./{}:+@~ ]+$/.test(value) || !value.includes("/")) return false;
  const looksLikePath =
    FS_ROOT_RE.test(value) ||
    /^(?:@(?:executable_path|loader_path|rpath)|~|\.{1,2})\//.test(value) ||
    /(?:^|\/)\.\.\//.test(value) ||
    /^[A-Za-z][A-Za-z_.-]*(?:\/[A-Za-z][A-Za-z_.-]*){2,}\/$/.test(value) ||
    /\/[^/]*[A-Za-z][^/]*\.[a-z][a-z0-9]{1,5}$/.test(value);
  if (!looksLikePath) return false;
  // Prefix, extension and `..` only skip a value whose segments are all names,
  // not a random key painted to look like a path (`<random32>/a.sh`).
  return !value.split("/").some((seg) => isHighEntropyPathSegment(seg));
}

/** Splits a run of letters and digits into word, acronym and digit tokens. */
const WORD_TOKEN_RE = /[A-Z]{2,}(?![a-z])|[A-Z][a-z]+|[a-z]+|\d+|[A-Z]/g;

/**
 * Share of a run's letters that sit inside a word of three or more letters
 * (`InterDisplay`, `CommandLineTools`: 1.0; a random key: well under 0.5).
 */
export function wordShare(run: string): number {
  const letters = (run.match(/[A-Za-z]/g) ?? []).length;
  if (letters === 0) return 1;
  const inWords = (run.match(WORD_TOKEN_RE) ?? [])
    .filter((t) => /^[A-Za-z]+$/.test(t) && t.length >= 3)
    .reduce((n, t) => n + t.length, 0);
  return inWords / letters;
}

/**
 * True for a path segment that is itself a secret:
 * a hex or UUID value of 16+ digits (dashes ignored), a 16+ character
 * alphanumeric run with upper case, lower case and a digit, or a 16+
 * alphanumeric run in which fewer than 70% of the letters sit inside words
 * (`wordShare` replaces the old whole-segment 4.5 bits/char gate, which fired
 * on any long file name). `.`, `..`, `~` and dyld tokens (`@executable_path`)
 * are never secret-like. Known limit: a random run of lower-case letters only
 * reads as one word.
 */
function isHexOrUuidSegment(seg: string): boolean {
  const bare = seg.replace(/-/g, "");
  return /^[0-9a-fA-F]{16,}$/.test(bare) && /\d/.test(bare) && /[a-fA-F]/.test(bare);
}

function isHighEntropyPathSegment(seg: string): boolean {
  if (seg.length === 0 || seg === "." || seg === ".." || seg === "~" || seg.startsWith("@")) return false;
  if (isHexOrUuidSegment(seg)) return true;
  return seg.split(/[^A-Za-z0-9]+/).some((run) => {
    if (run.length < 16) return false;
    // Mixed-case + digit is the original secret-like arm (a token such as
    // `x9TokenSecretValue1ab` is word-like enough to pass wordShare).
    if (/[A-Z]/.test(run) && /[a-z]/.test(run) && /\d/.test(run)) return true;
    return wordShare(run) < 0.7;
  });
}

/**
 * True for a camel/Pascal-case API or key name built only from letters and
 * dots: `NSAutomaticSpellingCorrectionEnabled`,
 * `Xcode.DebuggerFoundation.Launcher.LLDB`, `reloadWidgetsOnLaunch`. It must
 * tile into words — at least three of three or more letters, at most two short
 * ones — which random mixed-case letters (many one- and two-letter runs) and a
 * single long lower-case run never do. Digits make it not a name.
 */
function isCamelIdentifier(value: string): boolean {
  if (!/^[A-Za-z][A-Za-z.]*[A-Za-z]$/.test(value)) return false;
  const words: string[] = [];
  for (const part of value.split(".")) {
    if (part.length === 0) return false;
    const found = part.match(/[A-Z]{2,}(?![a-z])|[A-Z][a-z]+|[a-z]+|[A-Z]/g) ?? [];
    if (found.join("") !== part) return false;
    words.push(...found);
  }
  const long = words.filter((w) => w.length >= 3).length;
  const short = words.length - long;
  return long >= 3 && short <= 2;
}

/** One piece of a delimited name: a word, a version, or a size/quant tag. */
const NAME_TOKEN_RE =
  /^(?:[a-z]+\d*|[A-Z][a-z]+\d*|[A-Z]+\d*|[A-Za-z]?\d+[A-Za-z]{0,2}|[A-Za-z]\d+[A-Za-z]\d*|[A-Za-z])$/;

/**
 * True for a name built from words, versions and tags joined by `- _ . /`:
 * Hugging Face repo ids and model files (`unsloth/Qwen3.5-0.8B-GGUF`,
 * `Llama-3.2-1B-Instruct-Q4_0.gguf`, `qwen2.5-3b-instruct-q4_k_m`). Needs at
 * least four short tokens, all of them word-, version- or tag-shaped, and two
 * real words. A random secret does not split into such tokens (a base64 AWS
 * secret key has long mixed-case pieces and one or two slashes), so it is still
 * reported.
 */
function isDelimitedName(value: string): boolean {
  if (!/^[A-Za-z0-9._\-/]+$/.test(value)) return false;
  const tokens = value.split(/[-_./]+/).filter((t) => t.length > 0);
  if (tokens.length < 4) return false;
  // A long token is still a name when it is made of words
  // (`ELBSecurityPolicy`), and a 13-digit run is a millisecond timestamp.
  const nameToken = (t: string) =>
    (t.length <= 12 && NAME_TOKEN_RE.test(t)) ||
    (/^[A-Za-z]{13,24}$/.test(t) && wordShare(t) >= 0.7) ||
    /^\d{13}$/.test(t);
  if (!tokens.every(nameToken)) return false;
  // A name has the odd versioned word (`Qwen3`, `v2`), not a run of them: three
  // or more `Word1-Word2-Word3` tokens is the shape of a generated key.
  if (tokens.filter((t) => /^[A-Za-z]{3,}\d+$/.test(t)).length >= 3) return false;
  return tokens.filter((t) => (t.match(/[A-Za-z]/g) ?? []).length >= 3).length >= 2;
}

/**
 * True when an `rm` option list is both recursive and forced: `-rf`, `-fr`,
 * `-r -f`, `-Rf`, `--recursive --force`. `rm -f` alone removes one file and
 * `rm -r` alone prompts on write-protected files; neither is the `rm -rf` risk.
 */
export function isRecursiveForce(flags: string): boolean {
  let recursive = false;
  let force = false;
  for (const token of flags.trim().split(/\s+/)) {
    if (token.startsWith("--")) {
      if (token === "--recursive") recursive = true;
      if (token === "--force") force = true;
    } else if (token.startsWith("-")) {
      if (/[rR]/.test(token)) recursive = true;
      if (/f/.test(token)) force = true;
    }
  }
  return recursive && force;
}

/** Inline suppression: a line carrying this marker is skipped by all rules. */
export const IGNORE_MARKER = "aegis:ignore";

// ---------------------------------------------------------------------------
// IP classification
// ---------------------------------------------------------------------------

function octets(ip: string): number[] {
  return ip.split(".").map((part) => Number.parseInt(part, 10));
}

/**
 * Grades a literal IPv4 address. Reserved/loopback/documentation addresses and
 * netmasks are dropped (null) — they are configuration constants, not
 * environment coupling. RFC1918 space is low; routable space is medium.
 * `match` may carry a CIDR prefix (`10.0.0.0/8`): a private range written that
 * way is dropped too, while a routable one still reports.
 */
export function classifyIpv4(match: string): Severity | null {
  const [ip, prefix] = match.split("/") as [string, string | undefined];
  const [a, b] = octets(ip) as [number, number, number, number];
  if (a === 0 || a === 127) return null; // unspecified / loopback
  if (a === 255) return null; // broadcast + netmask literals (255.255.255.0)
  if (a >= 224) return null; // multicast + reserved
  if (a === 169 && b === 254) return null; // link-local
  if (a === 192 && b === 0) return null; // 192.0.2.0/24 TEST-NET-1 + IETF protocol space
  if (a === 198 && (b === 18 || b === 19 || b === 51)) return null; // benchmark + TEST-NET-2
  if (a === 203 && b === 0) return null; // TEST-NET-3
  const internal = a === 10 || (a === 192 && b === 168) || (a === 172 && b >= 16 && b <= 31) || (a === 100 && b >= 64 && b <= 127); // RFC1918 + CGNAT
  // A private range in CIDR form ("10.0.0.0/8") names a class of addresses, as
  // an SSRF blocklist or a trusted-proxy list does; it points at no host.
  if (internal && prefix !== undefined) return null;
  if (internal) return "low";
  return "medium";
}

/**
 * Expands a possibly `::`-compressed IPv6 literal into its 8 numeric groups.
 * Returns null when the text is not a well-formed address, which is how the
 * classifier drops near-misses the regex swept up.
 */
function expandIpv6(ip: string): number[] | null {
  const halves = ip.toLowerCase().split("::");
  if (halves.length > 2) return null; // "::" may appear at most once
  const groups = (part: string | undefined) => (part ? part.split(":") : []);
  const left = groups(halves[0]);
  const right = groups(halves[1]);

  if (halves.length === 1) {
    if (left.length !== 8) return null;
    return left.map((group) => Number.parseInt(group, 16));
  }

  const filled = 8 - left.length - right.length;
  if (filled < 1) return null; // "::" must stand for at least one zero group
  const all = [...left, ...Array.from({ length: filled }, () => "0"), ...right];
  return all.map((group) => Number.parseInt(group, 16));
}

/**
 * Grades a literal IPv6 address. Mirrors `classifyIpv4`: addresses that cannot
 * describe a real deployment target — loopback, link-local, unique-local,
 * multicast, and the documentation prefix — are dropped; anything routable is
 * low (an IPv6 literal in source is weaker environment coupling than IPv4,
 * which is usually an internal endpoint).
 */
export function classifyIpv6(ip: string): Severity | null {
  const groups = expandIpv6(ip);
  if (!groups) return null;

  const [first, second] = groups as [number, number, ...number[]];
  if (groups.every((group) => group === 0)) return null; // :: unspecified
  if (groups.slice(0, 7).every((group) => group === 0) && groups[7] === 1) return null; // ::1 loopback
  if ((first & 0xffc0) === 0xfe80) return null; // fe80::/10 link-local
  if ((first & 0xfe00) === 0xfc00) return null; // fc00::/7 unique-local
  if ((first & 0xff00) === 0xff00) return null; // ff00::/8 multicast
  if (first === 0x2001 && second === 0x0db8) return null; // 2001:db8::/32 documentation
  return "low";
}

// ---------------------------------------------------------------------------
// Secret rules
// ---------------------------------------------------------------------------

/** `.env`, `.env.local`, `prod.env`, `.envrc` and YAML: formats whose values need no quotes. */
const ENV_OR_YAML_PATH = /(?:^|\/)(?:\.env(?:\.[^/]+)?|\.envrc|[^/]+\.env)$|\.ya?ml$/i;

const KEY_NAME = String.raw`(?:(?:api|secret|private|access|auth|encryption|signing|master)[_-]?key|secret|token)`;
const PASSWORD_NAME = "(?:password|passwd|passphrase|pwd)";

/**
 * `NAME=value` / `name: value` as the whole line, quoted or not. The name may
 * carry a prefix (`STRIPE_SECRET_KEY`) but must end in the secret word, so
 * `TOKEN_URL` does not match, and must not say it is public.
 */
function configAssignment(name: string, minLength: number): RegExp {
  return new RegExp(
    String.raw`^\s*(?:-\s+)?(?:export\s+)?["']?(?![\w.-]*public)[\w.-]*${name}["']?\s*(?:=|:\s)\s*["']?(?![$<{!*&|>%])([^\s"'\x60]{${minLength},})["']?\s*(?:#.*)?$`,
    "gi",
  );
}

/**
 * Regex secret detection layered *on top of* TruffleHog. TruffleHog verifies
 * live credentials against provider APIs; these rules catch the same shapes
 * offline plus formats TruffleHog does not ship a detector for (npmrc auth
 * tokens, docker config auth blobs, credentials embedded in URLs, generic
 * assignment patterns gated by entropy).
 */
const SECRET_RULES: PatternRule[] = [
  {
    scanner: "gitleaks-replacement",
    id: "aws-access-key-id",
    title: "AWS access key ID",
    severity: "high",
    regex: /\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b/g,
    fix: "Deactivate the key in IAM, rotate it, and load it from the environment or AWS SSO instead of source.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "aws-secret-access-key",
    title: "AWS secret access key assignment",
    severity: "critical",
    regex:
      /(?:aws)?_?(?:secret|private)_?(?:access)?_?key\s*[:=]\s*["'`]([A-Za-z0-9/+=]{40})["'`]/gi,
    fix: "Rotate the key pair in IAM immediately and purge it from git history (git filter-repo).",
    minEntropy: 3.5,
  },
  {
    scanner: "gitleaks-replacement",
    id: "github-token",
    title: "GitHub personal access / OAuth token",
    severity: "critical",
    regex: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36})\b/g,
    fix: "Revoke the token at github.com/settings/tokens and issue a fine-grained replacement stored in a secret manager.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "github-fine-grained-token",
    title: "GitHub fine-grained personal access token",
    severity: "critical",
    regex: /\b(github_pat_[A-Za-z0-9_]{30,})\b/g,
    fix: "Revoke the token at github.com/settings/tokens and re-issue it with the narrowest repo scope needed.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "gitlab-token",
    title: "GitLab personal access token",
    severity: "critical",
    regex: /\b(glpat-[A-Za-z0-9_-]{20,})\b/g,
    fix: "Revoke the token in GitLab user settings and replace it with a project CI/CD variable.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "npm-token",
    title: "npm access token",
    severity: "critical",
    regex: /\b(npm_[A-Za-z0-9]{36})\b/g,
    fix: "Revoke via `npm token revoke` and inject the replacement as NPM_TOKEN at publish time.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "npmrc-auth-token",
    title: "npm registry auth token in .npmrc syntax",
    severity: "critical",
    regex: /_authToken\s*=\s*([A-Za-z0-9._~+/-]{16,}=*)/g,
    fix: "Replace the literal with an env reference (`_authToken=${NPM_TOKEN}`) and revoke the exposed token.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "slack-token",
    title: "Slack API token",
    severity: "critical",
    regex: /\b(xox[baprse]-[A-Za-z0-9-]{10,})\b/g,
    fix: "Revoke the token in the Slack app admin console and rotate the app credentials.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "slack-webhook",
    title: "Slack incoming webhook URL",
    severity: "high",
    regex: /https:\/\/hooks\.slack\.com\/services\/([A-Za-z0-9+/]{18,})/g,
    fix: "Delete the webhook in Slack — anyone holding the URL can post as the app — and re-create it as a secret.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "stripe-live-key",
    title: "Stripe live secret key",
    severity: "critical",
    regex: /\b((?:sk|rk)_live_[A-Za-z0-9]{20,})\b/g,
    fix: "Roll the key in the Stripe dashboard now; live keys move money.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "stripe-test-key",
    title: "Stripe test secret key",
    severity: "low",
    regex: /\b((?:sk|rk)_test_[A-Za-z0-9]{20,})\b/g,
    fix: "Test keys are low risk but still belong in the environment, not in source.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "google-api-key",
    title: "Google API key",
    severity: "high",
    regex: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    fix: "Regenerate the key in the GCP console and add HTTP-referrer or IP restrictions.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "gcp-service-account-key",
    title: "GCP service-account key material",
    severity: "critical",
    regex: /"type"\s*:\s*"(service_account)"/g,
    // The `type` marker alone is any document about service accounts. A key file
    // also carries the key itself: ~1,600 base64 characters inside "private_key",
    // which a placeholder ("...PRIVATE KEY-----\npretend\n-----END...") does not.
    requiresInFile: /"private_key"\s*:\s*"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\\n|\s)+[A-Za-z0-9+\/=]{64}/,
    fix: "Delete the service-account key in IAM and switch to workload identity federation.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "openai-api-key",
    title: "OpenAI API key",
    severity: "critical",
    regex: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/g,
    fix: "Revoke at platform.openai.com/api-keys and read the replacement from OPENAI_API_KEY.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "anthropic-api-key",
    title: "Anthropic API key",
    severity: "critical",
    regex: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g,
    fix: "Revoke in the Anthropic console and read the replacement from ANTHROPIC_API_KEY.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "huggingface-token",
    title: "Hugging Face access token",
    severity: "high",
    regex: /\b(hf_[A-Za-z0-9]{30,})\b/g,
    fix: "Revoke in Hugging Face account settings and use `huggingface-cli login` or HF_TOKEN.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "sendgrid-api-key",
    title: "SendGrid API key",
    severity: "critical",
    regex: /\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g,
    fix: "Delete the key in the SendGrid dashboard — it can send mail as your domain.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "twilio-api-key",
    title: "Twilio API key SID",
    severity: "high",
    regex: /\b(SK[0-9a-fA-F]{32})\b/g,
    fix: "Delete the key in the Twilio console and store the replacement in a secret manager.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "azure-storage-account-key",
    title: "Azure storage account key",
    severity: "critical",
    regex: /AccountKey\s*=\s*([A-Za-z0-9+/]{40,}={0,2})/gi,
    fix: "Rotate the storage key in Azure and prefer SAS tokens or managed identity.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "private-key-block",
    title: "PEM private key block",
    severity: "critical",
    regex: /-----BEGIN\s+(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED)?\s*PRIVATE KEY-----/g,
    // The header alone in a string literal (`toContain("-----BEGIN PRIVATE
    // KEY-----")`, a format check) carries no key material.
    lineExcludes: /PRIVATE KEY-----["'`]/,
    fix: "Treat the key as compromised: re-issue the key pair, purge from git history, and store keys outside the repo.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "docker-config-auth",
    title: "Docker registry auth blob (base64 user:password)",
    severity: "critical",
    regex: /"auth"\s*:\s*"([A-Za-z0-9+/]{20,}={0,2})"/g,
    fix: "Registry auth blobs are plain base64, not encryption. Rotate the registry password and use a credential helper.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "docker-login-password",
    title: "Docker login password on the command line",
    severity: "critical",
    regex: /docker\s+login\b[^\n]*?(?:-p|--password)[= ]+(\S{6,})/g,
    fix: "Use `--password-stdin`; a CLI password lands in shell history and process listings. Rotate the credential.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "basic-auth-in-url",
    title: "Credentials embedded in a connection URL",
    severity: "high",
    // Scheme is optional: protocol-relative URLs (`//user:pass@host`) carry the
    // same credential and are how this rule was bypassed.
    regex: /(?:\b[a-z][a-z0-9+.-]{2,}:)?\/\/[^/\s:@"']+:([^/\s:@"']{4,})@/g,
    fix: "Move the password out of the URL into an env var or connection-secret, and rotate it.",
    minEntropy: 2.0,
  },
  {
    scanner: "gitleaks-replacement",
    id: "jwt-token",
    title: "JSON Web Token literal",
    severity: "medium",
    regex: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    fix: "JWT payloads are readable by anyone. If it is a live session or service token, revoke and re-issue it.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "generic-api-key-assignment",
    title: "High-entropy value assigned to an api-key/secret/token name",
    severity: "high",
    regex:
      /\b(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?token)\s*[:=]\s*["'`]([A-Za-z0-9_\-+/.=]{16,})["'`]/gi,
    fix: "Read the value from the environment at runtime and rotate the exposed credential.",
    // Raised from 3.2: the name anchor alone let low-entropy config values
    // through. Hex-charset keys cap at 4.0 bits/char, so they are covered by
    // `generic-api-key-hex-assignment` below rather than by loosening this gate.
    minEntropy: 4.0,
  },
  {
    scanner: "gitleaks-replacement",
    id: "generic-api-key-hex-assignment",
    title: "Hex-encoded key assigned to an api-key/secret/token name",
    severity: "high",
    // A 32-char hex key is a very common issuance format, and its 16-symbol
    // alphabet caps Shannon entropy just under 4.0 — the shape carries the
    // signal here, so the gate only has to reject runs of a few characters.
    regex:
      /\b(?:api[_-]?key|apikey|api[_-]?secret|access[_-]?token|auth[_-]?token|client[_-]?secret|secret[_-]?key|private[_-]?token)\s*[:=]\s*["'`]([0-9a-f]{32,})["'`]/gi,
    fix: "Read the value from the environment at runtime and rotate the exposed credential.",
    minEntropy: 3.0,
  },
  {
    scanner: "gitleaks-replacement",
    id: "hardcoded-hmac-key",
    title: "Hard-coded HMAC key",
    severity: "high",
    // Node `createHmac(alg, "<key>")` and Python `hmac.new(b"<key>", …)`: a key
    // in source lets anyone who reads it forge the MAC.
    regex: /(?:\bcreateHmac\s*\(\s*["'`][\w-]+["'`]\s*,\s*|\bhmac\.new\s*\(\s*b?)["'`]([^"'`\n]{8,})["'`]/g,
    fix: "Load the HMAC key from a secret store and rotate it; anyone with the source can forge tokens signed with it.",
    minEntropy: 3.0,
  },
  {
    scanner: "gitleaks-replacement",
    id: "hardcoded-hex-private-key",
    title: "Hard-coded 64-hex private key",
    severity: "high",
    // A 256-bit key written next to `privateKey` / `private_key`. The name plus
    // the exact length keep this off public hex identifiers; a 40-hex Ethereum
    // address does not match.
    // Case-insensitive; a \w* prefix covers `myPrivateKey` / `PRIVATE_KEY`.
    // An optional quote before the separator covers JSON `{"privateKey": "…"}`.
    // `[:=](?!=)` rejects `==`. `privateKeyHash` fails the separator check.
    regex: /\b\w*private_?key["']?\s*[:=](?!=)\s*["'`]((?:0x)?[0-9a-fA-F]{64})["'`]/gi,
    fix: "Load the key from a secret store and rotate it; a 256-bit key in source is a private key.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "generic-password-assignment",
    title: "Literal password assignment",
    severity: "medium",
    regex: /\b(?:password|passwd|pwd|passphrase)\s*[:=]\s*["'`]([^"'`\n]{8,})["'`]/gi,
    fix: "Load the password from a secret store; if it is a real credential, rotate it.",
    // 2.2 bits/char is deliberately low: real passwords are short and word-like
    // ("Tr0ub4dor&3" scores ~3.3, "hunter22" ~2.5). Reviewed and kept as-is —
    // raising it here trades a whole class of real findings for little noise.
    minEntropy: 2.2,
  },
  {
    scanner: "gitleaks-replacement",
    id: "config-file-secret-assignment",
    title: "Secret value in an environment or YAML file",
    severity: "high",
    regex: configAssignment(KEY_NAME, 16),
    pathIncludes: ENV_OR_YAML_PATH,
    // A SealedSecret holds values encrypted for the cluster; it is made to be committed.
    unlessInFile: /^\s*kind:\s*["']?SealedSecret\b/m,
    fix: "Keep the value in a secret store or an untracked file, commit only a reference to it, and rotate it.",
    minEntropy: 3.0,
    classify: (value) => (looksLikeSecretValue(value) ? "high" : null),
  },
  {
    scanner: "gitleaks-replacement",
    id: "config-file-password-assignment",
    title: "Password in an environment or YAML file",
    severity: "high",
    regex: configAssignment(PASSWORD_NAME, 10),
    pathIncludes: ENV_OR_YAML_PATH,
    unlessInFile: /^\s*kind:\s*["']?SealedSecret\b/m,
    fix: "Keep the password in a secret store or an untracked file, commit only a reference to it, and rotate it.",
    minEntropy: 3.0,
    classify: (value) => (looksLikeSecretValue(value) ? "high" : null),
  },
  {
    scanner: "gitleaks-replacement",
    id: "env-lookup-literal-default",
    title: "Literal secret used as the default of an environment lookup",
    severity: "high",
    regex: new RegExp(
      `(?:${envLookupWithDefault(String.raw`(?!\w*public)\w*(?:${KEY_NAME}|${PASSWORD_NAME})`)})([^\\s"'\\x60{}$]{12,})["'\\x60}]`,
      "gi",
    ),
    fix: "Remove the default so a missing variable fails at startup, and rotate the exposed value.",
    minEntropy: 3.0,
    classify: (value) => (looksLikeSecretValue(value) ? "high" : null),
  },
  {
    scanner: "gitleaks-replacement",
    id: "high-entropy-string-assignment",
    title: "High-entropy string assigned to a variable",
    // Low by design: entropy is the only signal here, so the operator raises it
    // per-repo via aegis-rules.json rather than eating the noise everywhere.
    severity: "low",
    // Name-agnostic backstop for the rules above, which enumerate variable
    // names and so miss `const token = "..."` / `const appSecret = "..."`.
    regex: /\b\w+\s*[:=]\s*["'`]([A-Za-z0-9_\-+/.=]{20,})["'`]/g,
    fix: "Verify this value is a placeholder or move it to a secret manager and rotate it.",
    minEntropy: 4.0,
    // A hex or UUID segment tops out at 4 bits/char, so the 4.0 gate would
    // drop `<hex32>/a.sh` even after the path-shape check treats it as secret.
    // Bare hex (a git SHA assigned to a variable) still uses the 4.0 gate.
    skipEntropyIf: (value) => value.includes("/") && value.split("/").some(isHexOrUuidSegment),
    classify: (value) => (looksLikeIdentifier(value) ? null : "low"),
  },
];

// ---------------------------------------------------------------------------
// Path-traversal rules
// ---------------------------------------------------------------------------

const PATH_TRAVERSAL_RULES: PatternRule[] = [
  {
    scanner: "path-traversal",
    id: "fs-read-from-request",
    title: "Filesystem call takes a path derived from request input",
    severity: "high",
    regex:
      /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|createWriteStream|unlink|unlinkSync|sendFile|appendFile|openSync)\s*\([^)]{0,160}\b(?:req|request)\.(?:query|params|body|headers|url)\b/g,
    fix: "Resolve the path and assert it stays under an allowed root (path.resolve + startsWith), or map input through an allowlist of ids.",
  },
  {
    scanner: "path-traversal",
    id: "path-join-request-input",
    title: "Path join with unvalidated request input",
    severity: "high",
    regex:
      /\b(?:path\.(?:join|resolve)|os\.path\.join)\s*\([^)]{0,160}\b(?:req|request)\.(?:query|params|body|args|form|values|headers)\b/g,
    fix: "path.join does not prevent traversal. Normalize first, then reject any result outside the base directory.",
  },
  {
    scanner: "path-traversal",
    id: "python-open-request-input",
    title: "Python open() on request-controlled path",
    severity: "high",
    regex: /\bopen\s*\(\s*[^)]{0,120}\brequest\.(?:args|form|json|values|GET|POST)\b/g,
    fix: "Use werkzeug.utils.secure_filename or resolve against a fixed root and verify with os.path.commonpath.",
  },
  {
    scanner: "path-traversal",
    id: "encoded-traversal-sequence",
    title: "URL-encoded directory traversal sequence",
    severity: "high",
    regex: /(?:%2e%2e(?:%2f|%5c|\/|\\)|\.\.%2f|\.\.%5c)/gi,
    fix: "Decode once, then canonicalize and re-validate. Double-decoding is how traversal filters get bypassed.",
  },
  {
    scanner: "path-traversal",
    id: "literal-traversal-path",
    title: "Literal ../../.. traversal in a path string",
    severity: "medium",
    // A lookbehind, not a line exclude, skips only a literal that is the direct
    // argument of `import(` / `require(` (`import('../../../x')`). A traversal
    // later on the same line (`require("fs").readFileSync("../../../../etc/passwd")`,
    // `await import(userPath + "../../../../etc/passwd")`) still reports.
    // Also skipped: the pattern argument of grep (`grep -q '../../../data:/data' compose.yaml`
    // checks a manifest's text, it opens nothing) and a literal anchored to the
    // script's own directory (`"$DIR/../../../runtime/x"`), which is the fix itself.
    regex:
      /(?<!\b(?:import|require)\s*\(\s*)(?<!\b[ef]?grep(?:\s+-{1,2}[\w=-]+)*\s+)["'`](?!\$\{?\w*(?:DIR|ROOT)\}?\/)[^"'`\n]*(?:\.\.[\\/]){3,}[^"'`\n]*["'`]/g,
    fix: "Deep relative paths break when the working directory moves. Anchor to a module-relative or configured root.",
    // `import x from '../../../x'`, Sass `@use` / `@forward` / `@import`, dyld rpaths.
    lineExcludes:
      /(?:^\s*(?:\/\/|#|\*))|(?:import|require|from)\s|@(?:use|forward|import)\s|@(?:executable_path|loader_path|rpath)\//,
  },
  {
    scanner: "path-traversal",
    id: "archive-entry-path-join",
    title: "Archive entry name joined onto a path (zip-slip)",
    severity: "medium",
    regex:
      /\b(?:path\.join|path\.resolve|os\.path\.join)\s*\([^)]{0,120}\b(?:entry|zipEntry|zip_entry|member|tarinfo|archiveEntry)\b|\b(?:const|let|var)\s+\w+\s*=\s*(?:(?:zipEntry|archiveEntry)\.(?:path|fileName|entryName)|entry\.(?:fileName|entryName))\b/g,
    // `entry.path` is also a generic iterator field (fast-glob, readdirp, klaw),
    // so it is not a zip-slip source on its own. This rule has no file-level
    // gate; `zipEntry.path` / `entry.fileName` / `entry.entryName` stay.
    fix: "Archive entries can contain `../`. Resolve each entry and skip any that escapes the extraction root.",
  },
  {
    scanner: "path-traversal",
    id: "path-build-from-ctx-input",
    title: "Filesystem call takes a path from Koa/Express ctx or Fastify request",
    severity: "high",
    // `fs-read-from-request` anchors on `req`/`request` *and* a fixed property
    // list; Koa's `ctx`, Fastify's handler argument and any destructuring of
    // either walked straight past it.
    regex:
      /\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile|appendFile|openSync)\s*\([^)]{0,160}\b(?:ctx|context|request)\s*\./g,
    fix: "Resolve the path and assert it stays under an allowed root (path.resolve + startsWith).",
  },
  {
    scanner: "path-traversal",
    id: "go-file-open-from-request",
    title: "Go file open on a request-controlled path",
    severity: "high",
    regex:
      /\b(?:os\.Open(?:File)?|os\.ReadFile|ioutil\.ReadFile|os\.Create|os\.Remove)\s*\([^)]{0,160}\b(?:r\.URL\.Query|r\.Form|r\.PostForm|r\.FormValue|mux\.Vars)\b/g,
    fix: "Use filepath.Clean, then verify the result is still under the base directory before opening it.",
  },
  {
    scanner: "path-traversal",
    id: "ruby-file-read-from-params",
    title: "Ruby File operation on a params-controlled path",
    severity: "high",
    regex: /\bFile\.(?:read|open|join|delete|binread)\s*\([^)]{0,160}\b(?:params|request)\b/g,
    fix: "Reject the input unless it matches an allowlist, or use File.expand_path and check it stays under the root.",
  },
  {
    scanner: "path-traversal",
    id: "java-file-from-request-parameter",
    title: "Java file stream opened on a request parameter",
    severity: "high",
    regex:
      /\bnew\s+File(?:InputStream|Reader|OutputStream|Writer)?\s*\([^)]{0,160}\b(?:request|req)\.getParameter\b/g,
    fix: "Canonicalize with File.getCanonicalPath() and assert the result starts with the allowed base directory.",
  },
  {
    scanner: "path-traversal",
    id: "php-file-read-from-superglobal",
    title: "PHP file read from a request superglobal",
    severity: "high",
    regex:
      /\b(?:file_get_contents|fopen|readfile|include|include_once|require|require_once|unlink)\s*\(?[^;\n]{0,160}\$_(?:GET|POST|REQUEST|COOKIE)\b/g,
    fix: "Map the input through an allowlist of ids; realpath() alone still resolves outside the web root.",
  },
];

// ---------------------------------------------------------------------------
// Hardcoded-IP rules
// ---------------------------------------------------------------------------

// The lookarounds reject a four-number window inside a longer dotted run, so
// ASN.1 OIDs (1.3.6.1.5.5.7.3.2) and long version strings never match.
//
// A second lookbehind rejects a number that follows a browser User-Agent
// product token (`Chrome/120.0.0.0`, `Edg/120.0.0.0`). The skip is limited to
// those product names: a generic `(?<![A-Za-z]/)` would also hide a real
// address after any letter-slash (`host=foo/8.8.8.8`, `https://cdn.example.com/8.8.4.4/health`).
const IPV4_RE =
  /(?<![\d.])(?<!\b(?:Chrome|Chromium|Edg|Edge|Firefox|Safari|Version|OPR|AppleWebKit|Gecko|Mozilla|CriOS)\/)((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}(?:\/(?:3[0-2]|[12]?\d)(?!\d))?)(?!\.?\d)/g;

/**
 * Lines whose dotted numbers are not addresses: versioning metadata, OIDs named
 * as such, spec section references (§3.1.3.7), and SVG path / point data.
 */
/**
 * True when the `__html` a line passes to `dangerouslySetInnerHTML` is a fixed
 * string: a literal with no interpolation on the line itself, or an identifier
 * bound in the same file with `const NAME = "..."` / `` `...` `` (no `${`).
 */
export function innerHtmlIsConstant(line: string, content: string): boolean {
  const literal = /__html\s*:\s*(["'`])((?:(?!\1)[^\\]|\\.)*)\1\s*\}/.exec(line);
  if (literal) return !(literal[1] === "`" && (literal[2] as string).includes("${"));
  const named = /__html\s*:\s*([A-Za-z_$][\w$]*)\s*\}/.exec(line);
  if (!named) return false;
  const name = (named[1] as string).replace(/\$/g, "\\$");
  const decl = new RegExp(`\\bconst\\s+${name}\\s*(?::\\s*string\\s*)?=\\s*(["'\`])`).exec(content);
  if (!decl) return false;
  const quote = decl[1] as string;
  const start = decl.index + decl[0].length;
  for (let i = start; i < content.length; i++) {
    const ch = content[i];
    if (ch === "\\") {
      i++;
      continue;
    }
    if (quote === "`" && ch === "$" && content[i + 1] === "{") return false;
    if (quote !== "`" && ch === "\n") return false;
    if (ch === quote) return /^\s*(?:;|$|\n)/.test(content.slice(i + 1, i + 3));
  }
  return false;
}

const IPV4_LINE_EXCLUDES =
  /(?:version|semver|\bv\d+\.\d+|@\d+\.\d+\.\d+|\bchangelog\b|\breleases?\b|copyright|©|\boids?\b|\boid_|_oid\b|§|<(?:path|polygon|polyline)\b|\b(?:d|points|viewBox)\s*=\s*["'{])/i;

const HARDCODED_IP_RULES: PatternRule[] = [
  {
    scanner: "hardcoded-ip",
    id: "hardcoded-ipv4",
    title: "Hardcoded IPv4 address",
    severity: "medium",
    regex: IPV4_RE,
    fix: "Move the address to configuration. Baked-in IPs break on redeploy and leak internal topology.",
    // Version strings, OIDs, section numbers and SVG coordinates dominate the
    // false positives; drop the whole line when it reads like one of those.
    lineExcludes: IPV4_LINE_EXCLUDES,
    classify: classifyIpv4,
    // A comment or a prose document describes an address (`# 1.1.1.1 is
    // unreachable from the container`); only configuration and code pin one.
    skipCommentLines: true,
    pathExcludes: DOC_PATH,
  },
  {
    scanner: "hardcoded-ip",
    id: "hardcoded-ipv6",
    title: "Hardcoded IPv6 address",
    severity: "low",
    // Three shapes: the fully expanded form, a `::`-compressed form with a head,
    // and one that starts at `::`. The lookaround pair keeps the match from
    // starting mid-token, which is what stops C++/Ruby scope resolution
    // (`Foo::Bad`) and clock times (`12:34:56`) from reading as addresses.
    regex:
      /(?<![:.\w])(?:(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,7}:(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6})?|::(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,6}))(?![:.\w])/g,
    fix: "Move the address to configuration rather than embedding it in source.",
    classify: classifyIpv6,
    skipCommentLines: true,
    pathExcludes: DOC_PATH,
  },
];

// ---------------------------------------------------------------------------
// Weak-crypto rules
// ---------------------------------------------------------------------------

const MD5_CONSTRUCTOR_RE = /(?:createHash\s*\(\s*["'`]md5["'`]|hashlib\.md5\s*\(|MD5\.new\s*\(|md5\.New\s*\()/gi;
const SHA1_CONSTRUCTOR_RE = /(?:createHash\s*\(\s*["'`]sha-?1["'`]|hashlib\.sha1\s*\(|SHA1\.new\s*\(|sha1\.New\s*\()/gi;

const WEAK_CRYPTO_RULES: PatternRule[] = [
  {
    scanner: "weak-crypto",
    id: "weak-hash-md5",
    title: "MD5 hash construction",
    severity: "medium",
    regex: MD5_CONSTRUCTOR_RE,
    fix: "MD5 is collision-broken. Use SHA-256 for integrity, or argon2id/bcrypt for passwords.",
  },
  {
    scanner: "weak-crypto",
    id: "weak-hash-sha1",
    title: "SHA-1 hash construction",
    severity: "medium",
    regex: SHA1_CONSTRUCTOR_RE,
    fix: "SHA-1 is collision-broken. Move to SHA-256 or SHA-3.",
    // A certificate thumbprint (JWT `x5t`, Windows / Entra thumbprints) is SHA-1
    // by specification and identifies a certificate; it does not protect it.
    lineExcludes: /thumbprint|\bx5t\b|fingerprint|\.update\(\s*(?:cert|certificate)\w*\s*\)/i,
  },
  {
    scanner: "weak-crypto",
    id: "weak-cipher-des",
    title: "DES / 3DES cipher",
    severity: "high",
    // A bare quoted "des" is also a French word ("les", "des", "pour" in a
    // language-detection list), so it only counts on a line that talks about
    // ciphers, anywhere on the line (not only in a lookbehind). Unambiguous
    // forms always match: `des3`, `des-ede3`, `des-cbc`, Java `"DES/CBC/…"` and
    // `"DESede"`, Python `DES.new(` / `DES3.new(` / `from Crypto.Cipher import DES`,
    // Go `des.NewCipher(` / `des.NewTripleDESCipher(` / `"crypto/des"`.
    regex:
      /(?:["'`](?:des3(?:-[a-z0-9-]+)?|des-[a-z0-9-]+|desede(?:\/(?:ecb|cbc|cfb|ofb|ctr|gcm|pcbc)\/\w+)?|des\/(?:ecb|cbc|cfb|ofb|ctr|gcm|pcbc)\/\w+|crypto\/des)["'`]|\bDES3?\.new\s*\(|\bdes\.New(?:TripleDES)?Cipher\s*\(|\bfrom\s+Crypto(?:dome)?\.Cipher\s+import\s+(?:[\w, ]*?\b)?DES3?\b|\btriple.?des\b|(?:(?<=^.*\b(?:cipher|crypto|algorithm|encrypt|decrypt|key|mode|getInstance|SecretKeyFactory|SecretKeySpec|createCipheriv|createDecipheriv|createCipher|createDecipher)\b.*)|(?=["'`]des["'`].*\b(?:cipher|crypto|algorithm|encrypt|decrypt|key|mode|getInstance|SecretKeyFactory|SecretKeySpec|createCipheriv|createDecipheriv|createCipher|createDecipher)\b))["'`]des["'`])/gi,
    fix: "DES and 3DES are retired (64-bit blocks, Sweet32). Use AES-256-GCM.",
  },
  {
    scanner: "weak-crypto",
    id: "weak-cipher-rc4",
    title: "RC4 cipher",
    severity: "high",
    regex: /(?:["'`]rc4(?:-[a-z0-9]+)?["'`]|\bARC4\b|\bRC4\.new\s*\()/gi,
    fix: "RC4 has practical keystream biases. Use AES-256-GCM or ChaCha20-Poly1305.",
  },
  {
    scanner: "weak-crypto",
    id: "ecb-mode",
    title: "ECB block-cipher mode",
    severity: "high",
    // Deliberately not a bare `\bECB\b` — that matches prose in security docs
    // far more often than it matches a cipher selection.
    regex: /(?:["'`][a-z0-9-]*-ecb["'`]|MODE_ECB)/gi,
    fix: "ECB leaks plaintext structure block by block. Use GCM (authenticated) instead.",
  },
  {
    scanner: "weak-crypto",
    id: "deprecated-create-cipher",
    title: "crypto.createCipher (MD5-derived key, no IV)",
    severity: "high",
    regex: /\bcrypto\.createCipher(?:iv)?\s*\(\s*["'`](?:des|rc4|[a-z0-9-]*-ecb)/gi,
    fix: "Use crypto.createCipheriv with AES-256-GCM and a random 12-byte IV per message.",
  },
  {
    scanner: "weak-crypto",
    id: "insecure-random-for-secret",
    title: "Math.random() used to build a token/secret/nonce",
    severity: "high",
    regex:
      /\b(?:token|secret|password|passwd|apikey|api_key|nonce|salt|iv|session[_-]?id|otp)\b[^\n]{0,60}Math\.random\s*\(/gi,
    fix: "Math.random is not a CSPRNG. Use crypto.randomBytes / crypto.getRandomValues.",
  },
  {
    scanner: "weak-crypto",
    id: "pseudo-random-bytes",
    title: "crypto.pseudoRandomBytes (non-cryptographic)",
    severity: "high",
    regex: /\bcrypto\.pseudoRandomBytes\s*\(/g,
    fix: "Replace with crypto.randomBytes.",
  },
  {
    scanner: "weak-crypto",
    id: "tls-verification-disabled",
    title: "TLS certificate verification disabled",
    severity: "high",
    // The lookbehind skips text inside a grep pattern: `grep -Fq '`curl -k`' README.md`
    // checks that a document forbids the flag, it does not use it.
    regex:
      /(?<!\b[ef]?grep(?:\s+-{1,2}[\w=-]+)*\s+["'][^"'\n]*)(?:NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*["'`]?0|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true|ssl\._?create_unverified_context|ssl\.CERT_NONE|verify\s*=\s*False|--insecure\b|curl\b[^\n]*\s-k\b)/g,
    fix: "Disabling verification defeats TLS entirely. Trust a pinned CA bundle instead.",
  },
  {
    scanner: "weak-crypto",
    id: "jwt-algorithm-none",
    title: "JWT algorithm set to none",
    severity: "critical",
    regex: /["'`]?alg(?:orithm)?["'`]?\s*[:=]\s*["'`]none["'`]/gi,
    fix: "`alg: none` means unsigned tokens anyone can forge. Pin an explicit allowlist (RS256/EdDSA).",
  },
  {
    scanner: "weak-crypto",
    id: "weak-rsa-key-size",
    title: "RSA key size below 2048 bits",
    severity: "high",
    regex: /(?:modulusLength|key_?size|rsa_keygen_bits|-b\s)\s*[:=]?\s*(?:512|1024)\b/g,
    fix: "Generate at least 2048-bit RSA, or prefer Ed25519.",
  },
  {
    scanner: "weak-crypto",
    id: "static-initialization-vector",
    title: "Static / hardcoded initialization vector",
    severity: "medium",
    regex: /\biv\s*[:=]\s*(?:Buffer\.from\s*\(\s*)?["'`]([A-Za-z0-9+/=]{8,})["'`]/g,
    fix: "Reusing an IV across messages breaks CTR/GCM confidentiality. Generate a fresh random IV per encryption.",
  },
  {
    scanner: "weak-crypto",
    id: "hardcoded-crypto-salt",
    title: "Hardcoded password-hashing salt",
    severity: "medium",
    regex: /\bsalt\s*[:=]\s*["'`]([^"'`\n]{4,})["'`]/gi,
    fix: "A shared salt lets one rainbow table cover every user. Generate a random per-user salt.",
  },
  {
    scanner: "weak-crypto",
    id: "weak-hash-md5-broad",
    title: "MD5 hash construction (language-agnostic)",
    severity: "medium",
    // `weak-hash-md5` only knows the JS/Python/Ruby/Go constructors. This covers
    // Java MessageDigest, PHP's md5 builtin, C# MD5.Create and Rust's Md5 type.
    // `(?<!file)md5(` (with the `i` flag) so `computeMd5(`, `myMD5(`, `hash_md5(`
    // and `_md5(` report; Terraform `filemd5(` does not.
    regex: /(?:["'`]MD5["'`]|\.getInstance\s*\(\s*["'`]MD5["'`]|(?<!file)md5\s*\(|MD5\.Create\s*\(|Md5::new\s*\()/gi,
    fix: "MD5 is collision-broken. Use SHA-256 for integrity, argon2id/bcrypt for passwords.",
    // One finding per line: leave lines the language-specific rule already reports.
    lineExcludes: new RegExp(MD5_CONSTRUCTOR_RE.source, "i"),
    // `.d.ts` only declares types (`createHash(a: "sha256" | "md5")`); it constructs nothing.
    pathExcludes: /(?:^|\/)node_modules\/|\.d\.ts$/,
  },
  {
    scanner: "weak-crypto",
    id: "weak-hash-sha1-broad",
    title: "SHA-1 hash construction (language-agnostic)",
    severity: "medium",
    // Quoted `"sha1"` is skipped when it is the first argument of `createHmac(`
    // (HMAC-SHA1 is not a weak hash). The skip is a lookbehind on the match, so
    // a separate `sha1(pw)` on the same line still reports.
    regex:
      /(?:(?<!createHmac\s*\(\s*)["'`]SHA-?1["'`]|\.getInstance\s*\(\s*["'`]SHA-?1["'`]|(?<!file)sha-?1\s*\(|SHA1\.Create\s*\(|Sha1::new\s*\()/gi,
    fix: "SHA-1 is collision-broken. Move to SHA-256 or SHA-3.",
    lineExcludes: new RegExp(SHA1_CONSTRUCTOR_RE.source, "i"),
    // `.d.ts` only declares types (`createHash(a: "sha256" | "md5")`); it constructs nothing.
    pathExcludes: /(?:^|\/)node_modules\/|\.d\.ts$/,
  },
];

// ---------------------------------------------------------------------------
// Custom multi-language rules
// ---------------------------------------------------------------------------

/**
 * Language-tagged rules for sinks the external scanners cover unevenly.
 * Semgrep's free rule packs are strongest on JS/Python; PowerShell and shell
 * get almost nothing, which is exactly where operational scripts live.
 */
const CUSTOM_PATTERN_RULES: PatternRule[] = [
  // --- Python -------------------------------------------------------------
  {
    scanner: "custom-patterns",
    id: "python-eval-exec",
    title: "Python eval()/exec() on a runtime value",
    severity: "high",
    languages: ["python"],
    regex: /\b(?:eval|exec)\s*\(\s*(?!["'](?:[^"']*)["']\s*\))/g,
    fix: "eval/exec grant arbitrary code execution. Use ast.literal_eval for data, or a dispatch dict for behaviour.",
  },
  {
    scanner: "custom-patterns",
    id: "python-pickle-load",
    title: "Python pickle deserialization",
    severity: "high",
    languages: ["python"],
    regex: /\b(?:pickle|cPickle|dill|shelve)\.(?:loads?|Unpickler)\s*\(/g,
    fix: "Unpickling executes constructor code. Use JSON, or sign the payload and verify before loading.",
  },
  {
    scanner: "custom-patterns",
    id: "python-os-system",
    title: "Python os.system / os.popen command execution",
    severity: "high",
    languages: ["python"],
    regex: /\bos\.(?:system|popen[234]?)\s*\(/g,
    fix: "Use subprocess.run([...]) with an argument list so the shell never parses your string.",
  },
  {
    scanner: "custom-patterns",
    id: "python-subprocess-shell-true",
    title: "Python subprocess with shell=True",
    severity: "high",
    languages: ["python"],
    regex: /\bsubprocess\.(?:run|call|check_output|check_call|Popen)\s*\([^)]{0,200}shell\s*=\s*True/g,
    fix: "Drop shell=True and pass an argument list; with a shell, any interpolated value becomes code.",
  },
  {
    scanner: "custom-patterns",
    id: "python-yaml-unsafe-load",
    title: "Python yaml.load without SafeLoader",
    severity: "high",
    languages: ["python"],
    regex: /\byaml\.load\s*\((?![^)]*(?:SafeLoader|safe_load))/g,
    fix: "Use yaml.safe_load — the default loader can instantiate arbitrary Python objects.",
  },
  {
    scanner: "custom-patterns",
    id: "python-fstring-sql",
    title: "SQL statement built by f-string / concatenation",
    severity: "high",
    languages: ["python"],
    regex:
      /(?:execute|executemany|raw|cursor\.execute)\s*\(\s*(?:f["']|["'][^"']*["']\s*(?:%|\+|\.format))/gi,
    fix: "Pass parameters as the second argument (`cur.execute(sql, params)`) so the driver binds them.",
  },
  {
    scanner: "custom-patterns",
    id: "python-assert-as-validation",
    title: "assert used for runtime validation",
    severity: "medium",
    languages: ["python"],
    regex: /^\s*assert\s+(?:request|user|token|auth|is_|has_|permission)/gm,
    fix: "`python -O` strips asserts. Raise an explicit exception for security checks.",
    // Asserting on request/user objects is the whole point of a test suite.
  },
  {
    scanner: "custom-patterns",
    id: "python-tempfile-mktemp",
    title: "Predictable temp file (tempfile.mktemp)",
    severity: "medium",
    languages: ["python"],
    regex: /\btempfile\.mktemp\s*\(/g,
    fix: "Use tempfile.mkstemp / NamedTemporaryFile — mktemp races between the name check and the open.",
  },

  // --- JavaScript / TypeScript --------------------------------------------
  {
    scanner: "custom-patterns",
    id: "js-innerhtml-from-input",
    title: "innerHTML assigned from request/user data",
    severity: "high",
    languages: ["javascript"],
    // Two shapes: assigned straight from a request-ish expression (no string
    // literal in the way), or concatenated / interpolated into markup — the
    // second is the common one and a literal-free pattern walks past it.
    regex:
      /\binnerHTML\s*=\s*(?:[^"'`\n]{0,80}?\b(?:req|request|input|data|user|payload|params|query|body)\b|[^\n]{0,120}?(?:\+|\$\{)\s*[\w.]{0,40}(?:req|input|user|payload|param|quer|body|data))/gi,
    fix: "Assign through textContent, or sanitize with DOMPurify before it reaches innerHTML.",
  },
  {
    scanner: "custom-patterns",
    id: "js-document-write",
    title: "document.write()",
    severity: "medium",
    languages: ["javascript"],
    // An empty argument list is prose ("avoid document.write()"), not a call.
    regex: /\bdocument\.write(?:ln)?\s*\((?!\s*\))/g,
    fix: "document.write parses its argument as HTML and blocks the parser. Build nodes and append them instead.",
  },
  {
    scanner: "custom-patterns",
    id: "angular-bypass-security-trust",
    title: "Angular DomSanitizer bypassSecurityTrust* on a runtime value",
    severity: "medium",
    languages: ["javascript"],
    // A constant string argument is known markup; anything else turns off
    // Angular's XSS sanitizer for whatever reaches it.
    regex: /\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\((?!\s*["'][^"'`]*["']\s*\))/g,
    fix: "Let Angular sanitize the value, or sanitize it (DOMPurify) before bypassing and note why raw HTML is required.",
  },
  {
    scanner: "custom-patterns",
    id: "nosql-where-injection",
    title: "MongoDB $where built from a runtime value",
    severity: "high",
    // `$where` runs JavaScript on the server; concatenating or interpolating
    // input into it is NoSQL (and JS) injection.
    regex: /\$where["']?\s*:\s*(?:"[^"\n]*"\s*\+|'[^'\n]*'\s*\+|`[^`\n]*\$\{)/g,
    fix: "Drop $where; express the filter with query operators ($eq, $in) on typed values.",
  },
  {
    scanner: "custom-patterns",
    id: "express-serve-index",
    title: "Directory listing (serve-index)",
    severity: "low",
    languages: ["javascript"],
    // A definition (`function serveIndex(`) is not a directory listing.
    regex: /(?<!\bfunction\s+)\bserveIndex\s*\(/g,
    fix: "Directory listings expose every file in the folder. Serve known files only, or restrict the route.",
  },
  {
    scanner: "custom-patterns",
    id: "xml-external-entities-enabled",
    title: "XML parser with entity substitution or DTD loading enabled (XXE)",
    severity: "high",
    // libxml2 / libxmljs (`XML_PARSE_NOENT`, `XML_PARSE_DTDLOAD`, `noent: true`),
    // PHP `LIBXML_NOENT`, lxml `resolve_entities=True`, Java
    // `setExpandEntityReferences(true)`.
    regex:
      /\b(?:XML_PARSE_NOENT|XML_PARSE_DTDLOAD|LIBXML_NOENT|LIBXML_DTDLOAD)\b|\bnoent\s*:\s*true\b|\bresolve_entities\s*=\s*True\b|\bsetExpandEntityReferences\s*\(\s*true\s*\)/g,
    fix: "Parse untrusted XML with entity substitution and DTD loading off (the parser default).",
  },
  {
    scanner: "custom-patterns",
    id: "react-dangerously-set-inner-html",
    title: "React dangerouslySetInnerHTML",
    severity: "medium",
    languages: ["javascript"],
    regex: /\bdangerouslySetInnerHTML\s*=\s*\{/g,
    fix: "Render the value as text, or sanitize it (DOMPurify) at the boundary and note why raw HTML is required.",
    // A fixed string (an inline theme script) cannot carry anyone's input.
    rejectInFile: (line, content) => innerHtmlIsConstant(line, content),
  },
  {
    scanner: "custom-patterns",
    id: "js-eval-on-runtime-value",
    title: "JavaScript eval() / new Function() on a runtime value",
    severity: "high",
    languages: ["javascript"],
    // Skips a constant-string argument (already-known code) and empty parens,
    // which is how both appear in documentation and in rule titles.
    // A template literal with `${…}` is not a constant (`eval(\`\${x}\`)`,
    // `new Function(\`return \${userInput}\`)`). Plain strings and backtick
    // literals with no `$` still count as constant.
    regex:
      /\beval\s*\((?!\s*\)|\s*(?:"[^"\n]*"|'[^'\n]*'|`[^`$\n]*`)\s*\))|\bnew\s+Function\s*\((?!\s*\)|\s*(?:(?:"[^"\n]*"|'[^'\n]*'|`[^`$\n]*`)\s*,\s*)*(?:"[^"\n]*"|'[^'\n]*'|`[^`$\n]*`)\s*,?\s*\))/g,
    fix: "eval and new Function compile whatever string reaches them. Use a dispatch object or JSON.parse for data.",
  },
  {
    scanner: "custom-patterns",
    id: "js-child-process-template-string",
    title: "Shell command built from a template string",
    severity: "high",
    languages: ["javascript"],
    // A bare call (`exec(...)`, from `import { exec } from "node:child_process"`)
    // or one on a child_process handle. Other `.exec` methods — SQLite/Drizzle
    // `db.exec`, `RegExp#exec` — are not shell execution and must not match.
    regex:
      /(?:\b(?:child_process|childProcess|cp)\s*\.\s*|(?<![.\w$]))(?:exec|execSync|spawn|spawnSync|execFile|execFileSync)\s*\(\s*`[^`]*\$\{/g,
    fix: "Interpolation makes the value part of the command. Pass an argument array to execFile/spawn instead.",
  },

  // --- PowerShell ---------------------------------------------------------
  {
    scanner: "custom-patterns",
    id: "powershell-invoke-expression",
    title: "PowerShell Invoke-Expression / IEX",
    severity: "high",
    languages: ["powershell"],
    regex: /(?:\bInvoke-Expression\b|\bIEX\b)/gi,
    fix: "IEX executes whatever string reaches it. Call the cmdlet directly or use a scriptblock with & .",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-download-execute",
    title: "PowerShell download-and-execute chain",
    severity: "critical",
    languages: ["powershell"],
    regex:
      /(?:Net\.WebClient|Invoke-WebRequest|Invoke-RestMethod|curl|wget)[^\n]{0,120}\|\s*(?:IEX|Invoke-Expression)/gi,
    fix: "Download to a file, verify a signature or hash, then execute. Never pipe remote content into an evaluator.",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-skip-certificate-check",
    title: "PowerShell certificate validation disabled",
    severity: "high",
    languages: ["powershell"],
    regex:
      /(?:-SkipCertificateCheck\b|ServerCertificateValidationCallback\s*=\s*\{?\s*\$?true|\[System\.Net\.ServicePointManager\]::ServerCertificateValidationCallback)/gi,
    fix: "Trust the correct CA or pin the thumbprint instead of accepting every certificate.",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-plaintext-secure-string",
    title: "ConvertTo-SecureString -AsPlainText",
    severity: "high",
    languages: ["powershell"],
    regex: /ConvertTo-SecureString\b[^\n]{0,120}-AsPlainText/gi,
    fix: "A SecureString built from a literal is not secret. Read the credential from a vault or Get-Credential.",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-plaintext-password-variable",
    title: "PowerShell password variable assigned a literal",
    severity: "high",
    languages: ["powershell"],
    regex: /\$(?:password|passwd|pwd|secret|apikey|token)\s*=\s*["'][^"'\n]{6,}["']/gi,
    fix: "Pull the value from Get-Credential, SecretManagement, or an environment variable.",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-assembly-load",
    title: "Reflective assembly load",
    severity: "high",
    languages: ["powershell"],
    regex: /\[(?:System\.)?Reflection\.Assembly\]::Load(?:File|WithPartialName)?\s*\(/gi,
    fix: "Loading assemblies from bytes at runtime is a common in-memory execution technique. Reference a signed assembly instead.",
  },
  {
    scanner: "custom-patterns",
    id: "powershell-runkey-persistence",
    title: "Registry Run-key persistence",
    severity: "high",
    languages: ["powershell"],
    regex: /(?:HKCU|HKLM|HKEY_[A-Z_]+):?\\+(?:SOFTWARE\\+)?Microsoft\\+Windows\\+CurrentVersion\\+Run/gi,
    fix: "Auto-start registration belongs in an installer with user consent, not inline in a script.",
  },

  // --- Shell --------------------------------------------------------------
  {
    scanner: "custom-patterns",
    id: "shell-pipe-to-interpreter",
    title: "Remote content piped straight into a shell",
    severity: "critical",
    languages: ["shell", "any"],
    regex: /(?:curl|wget)\b[^\n|]{0,160}\|\s*(?:sudo\s+)?(?:ba|z|k)?sh\b/g,
    skipCommentLines: true,
    fix: "Download, checksum, review, then run. A piped installer executes whatever the server returns at that moment.",
  },
  {
    scanner: "custom-patterns",
    id: "shell-eval-command-substitution",
    title: "eval over command substitution",
    severity: "high",
    languages: ["shell"],
    regex: /\beval\s+["']?\$\(/g,
    skipCommentLines: true,
    fix: "Assign the output to a variable and branch on it; eval re-parses the result as code.",
  },
  {
    scanner: "custom-patterns",
    id: "shell-predictable-temp-file",
    title: "Predictable /tmp path",
    severity: "medium",
    languages: ["shell"],
    regex: /(?:>|>>|=|\s)\/tmp\/[A-Za-z0-9._-]+(?:\$\$)?(?:\s|$|")/g,
    skipCommentLines: true,
    fix: "Use mktemp so an attacker cannot pre-create or symlink the path.",
    lineExcludes: /mktemp/,
  },
  {
    scanner: "custom-patterns",
    id: "shell-recursive-force-remove-root",
    title: "rm -rf against a root-anchored, unquoted or root-reaching path",
    severity: "high",
    languages: ["shell", "any"],
    // Group 1 is the option list; `classifyRmFlags` keeps only recursive *and*
    // forced removals, so `rm -f "$pidfile"` and `rm -r dir` do not match.
    // A target is risky when it is a literal `/…`, an unquoted `$var` (an empty
    // or spaced value changes what is removed), or a quoted `"$var"` that is
    // *followed by a root-reaching tail* (`"$var/"`, `"$var"/*`, `"$var/*"`,
    // `"$A/$B"`, `"${A}/${B}"`): an empty first variable then removes `/` or
    // `/$B`. A bare quoted `"$var"` is one empty argument when unset — `rm`
    // errors and removes nothing — so it is not flagged, and neither is
    // `"$var/sub"` (that reaches `/sub`, not the root).
    regex:
      /\brm\s+((?:-{1,2}[A-Za-z][\w-]*\s+)+)(?:\/(?!var\/lib\/apt\/lists\/(?:\*(?=[\s;&|)"']|$)|["']?(?=[\s;&|)|$]))|var\/cache\/(?:apt|apk|yum|dnf)\/(?:\*(?=[\s;&|)"']|$)|["']?(?=[\s;&|)|$])))|\$\{?\w+|"\$\{?\w+\}?(?:\/"?\*?|"\/\*?|\/\*"|\/\$\{?\w+\}?")(?=[\s;&|)]|$)|\/(?:var\/lib\/apt\/lists\/(?:\*(?=[\s;&|)"']|$)|["']?(?=[\s;&|)|$]))|var\/cache\/(?:apt|apk|yum|dnf)\/(?:\*(?=[\s;&|)"']|$)|["']?(?=[\s;&|)|$])))\s+(?!\d*[<>])[^\s;&|)#])/g,
    classify: (flags) => (isRecursiveForce(flags) ? "high" : null),
    skipCommentLines: true,
    fix: "Quote the variable and guard it: `[ -n \"$dir\" ] && [ -d \"$dir\" ] || exit 1`. An empty variable in `$dir/` or `$dir/*` turns this into `rm -rf /`.",
  },
  {
    scanner: "custom-patterns",
    id: "shell-world-writable-chmod",
    title: "chmod granting world write/execute",
    severity: "medium",
    languages: ["shell", "any"],
    regex: /\bchmod\s+(?:-R\s+)?(?:777|776|766|666|a\+rwx|o\+w)\b/g,
    skipCommentLines: true,
    fix: "Grant the narrowest mode that works — 755 for executables, 644 for data, 600 for secrets.",
  },

  // --- Language-agnostic --------------------------------------------------
  {
    scanner: "custom-patterns",
    id: "long-base64-blob",
    title: "Long base64 blob embedded in source",
    severity: "low",
    regex: /["'`]([A-Za-z0-9+/]{120,}={0,2})["'`]/g,
    fix: "Embedded blobs hide payloads and credentials from review. Store the artifact as a file with a checksum.",
    minEntropy: 4.5,
    // Uniqueness guard independent of the entropy gate: an operator who lowers
    // the custom-patterns gate through aegis-rules.json would otherwise start
    // matching runs of a few repeated characters. Real base64 of compressed or
    // random bytes spans most of the alphabet; a 120-char blob built from ≤8
    // distinct characters is padding or an encoded pattern, not an artifact.
    classify: (value: string): Severity | null => (new Set(value).size <= 8 ? null : "low"),
  },
  {
    scanner: "custom-patterns",
    id: "security-todo-marker",
    title: "Unresolved security TODO/FIXME/HACK",
    severity: "info",
    regex:
      /(?:TODO|FIXME|HACK|XXX)\b[^\n]{0,80}?\b(?:secur|auth|authz|vulnerab|inject|sanitiz|escap|encrypt|permission|exploit|csrf|xss)/gi,
    fix: "Track it as an issue with an owner; an inline marker is not a plan.",
    // A changelog entry describing a *fixed* auth bug, contributor docs telling
    // people to report vulnerabilities, and generated output are all markers
    // nobody can action here. (Test and example paths are marked, not dropped.)
    pathExcludes: DOC_OR_GENERATED_PATH,
  },
  {
    scanner: "custom-patterns",
    id: "disabled-security-control",
    title: "Security control disabled inline",
    severity: "medium",
    regex:
      /(?:\bnosec\b|\bnosemgrep\b|eslint-disable(?:-next)?-line\s+security|type:\s*ignore\[.*security|#\s*noqa:\s*S\d|SkipSecurity|disableSecurity|allow_insecure\s*=\s*(?:true|True))/g,
    fix: "Suppressions need a written justification next to them, or they outlive the reason they were added.",
  },
  // --- Apple platform (entitlements, Info.plist, Swift) ---------------------
  // Plists and entitlement files are scanned as plain text; `<key>` makes these
  // match only there. The first two are properties of a code signature, so they
  // are worth a line in a report even though many apps legitimately need them.
  {
    scanner: "custom-patterns",
    id: "macos-hardened-runtime-exception",
    title: "Hardened-runtime exception entitlement",
    severity: "medium",
    regex:
      /<key>com\.apple\.security\.cs\.(?:disable-library-validation|allow-unsigned-executable-memory|allow-dyld-environment-variables|disable-executable-page-protection)<\/key>/g,
    fix: "Each of these lets unsigned or injected code run inside the signed app. Keep one only if the app cannot work without it, and say why next to it.",
  },
  {
    scanner: "custom-patterns",
    id: "macos-sandbox-temporary-exception",
    title: "App Sandbox temporary-exception entitlement",
    severity: "low",
    regex: /<key>com\.apple\.security\.temporary-exception\.[\w.-]+<\/key>/g,
    fix: "Temporary exceptions widen the sandbox and Apple reviews them case by case. Prefer a scoped entitlement or a user-granted bookmark.",
  },
  {
    scanner: "custom-patterns",
    id: "swift-keychain-accessible-always",
    title: "Keychain item readable while the device is locked",
    severity: "medium",
    languages: ["any"],
    regex: /\bkSecAttrAccessible(?:Always|AlwaysThisDeviceOnly)\b/g,
    fix: "kSecAttrAccessibleAlways is deprecated and exposes the item on a locked device. Use kSecAttrAccessibleAfterFirstUnlock (or WhenUnlocked) instead.",
  },
];

// ---------------------------------------------------------------------------
// Network-exposure rules
// ---------------------------------------------------------------------------

/**
 * Container and deploy files, where a server *must* bind 0.0.0.0 to be reached
 * through the published port: Dockerfiles, compose files, entrypoint scripts,
 * Procfiles, Kubernetes / Helm manifests, dev containers and CI definitions.
 */
const CONTAINER_OR_DEPLOY_PATH =
  /(?:^|\/)(?:Dockerfile|Containerfile)(?:[.-][^/]*)?$|\.dockerfile$|(?:^|\/)(?:docker-)?compose[^/]*\.ya?ml$|(?:^|\/)[^/]*entrypoint[^/]*$|(?:^|\/)Procfile(?:\.[^/]*)?$|(?:^|\/)(?:k8s|kubernetes|helm|charts|deploy|deployments?|manifests|\.devcontainer|\.github|\.circleci)\/|(?:^|\/)\.gitlab-ci\.ya?ml$/i;

/** Container / deploy files, tests, and prose docs (READMEs show `--host 0.0.0.0` run lines). */
const BIND_ALL_PATH_EXCLUDES = new RegExp(
  `${CONTAINER_OR_DEPLOY_PATH.source}|${TEST_PATH.source}|${DOC_PATH.source}`,
  "i",
);

/** Settings-module name parts that mean a non-production environment. */
const DEV_SETTINGS_NAME = "(?:local|dev|devel|develop|development|test|tests|testing|ci|debug|sandbox)";

/**
 * Django / Flask settings for a non-production environment: `settings_local.py`,
 * `settings/dev.py`, `config/testing.py`, `local_settings.py`, and test paths.
 * Turning debug or insecure cookies on there is the point of the file.
 */
const DEV_SETTINGS_PATH = new RegExp(
  `(?:^|/)(?:settings|config)(?:[._-]|/(?:[\\w-]*[._-])?)${DEV_SETTINGS_NAME}(?:[._-][\\w-]*)?\\.py$|(?:^|/)${DEV_SETTINGS_NAME}[._-]?settings\\.py$|${TEST_PATH.source}`,
  "i",
);

/**
 * Everything except a production-ish Django settings module (`settings.py`,
 * `settings_prod.py`, `settings/production.py`, `settings/base.py`). `DEBUG = True`
 * is an ordinary assignment anywhere else.
 */
const NOT_PRODUCTION_SETTINGS_PATH = new RegExp(
  `^(?!(?:.*/)?settings(?:[._-][\\w-]+)?\\.py$)(?!(?:.*/)?settings/[\\w-]+\\.py$)|${DEV_SETTINGS_PATH.source}`,
  "i",
);

/**
 * Hosts that are not a remote cleartext hop: reserved and documentation names
 * (RFC 2606 / 6761), mDNS and cluster-internal suffixes. A single-label host
 * (`http://api:8080`, compose service discovery) and an IP literal never match
 * the host shape in the first place.
 */
const NON_REMOTE_HOST =
  "(?:[a-z0-9-]+\\.)*(?:example\\.(?:com|org|net)|example|localhost|local|internal|lan|test|invalid|home\\.arpa|intranet|corp)(?=[:/\"'`\\s?#)]|$)";

/** A dotted DNS name ending in an alphabetic TLD. */
const REMOTE_HOST = "(?:[a-z0-9][a-z0-9-]{0,62}\\.)+[a-z]{2,24}(?=[:/\"'`\\s?#)]|$)";

/** First argument of an HTTP client call (`fetch(`, `requests.get(`, `http.Get(`, `http.NewRequest("GET", `). */
const HTTP_CLIENT_CALL =
  "\\b(?:fetch|axios(?:\\.(?:get|post|put|patch|delete|head|request))?|got(?:\\.(?:get|post|put|patch|delete|head|stream))?|ky(?:\\.(?:get|post|put|patch|delete|head))?|superagent\\.(?:get|post|put|patch|delete|head)|needle|https?\\.(?:get|request)|requests\\.(?:get|post|put|patch|delete|head|request)|httpx\\.(?:get|post|put|patch|delete|head|request|stream)|(?:urllib\\.request\\.)?urlopen|http\\.(?:Get|Post|PostForm|Head|NewRequest(?:WithContext)?)|\\$\\.(?:ajax|get|post|getJSON))\\s*\\(\\s*(?:(?:[^\"'`()\\n,]{0,40}|\"[A-Z]+\"|'[A-Z]+')\\s*,\\s*){0,2}[\"'`]";

/** An API base-URL / endpoint key in code or config (`baseURL:`, `API_URL=`, `"webhookUrl":`). */
const BASE_URL_KEY =
  "\\b[\\w-]{0,40}(?:base[_-]?url|api[_-]?url|api[_-]?base|api[_-]?host|endpoint|server[_-]?url|webhook[_-]?url|service[_-]?url)[\"']?\\s*[:=]\\s*[\"'`]?";

/** Browser-style wildcard or a reflected request `Origin` header as the allowed origin. */
const REFLECTED_ORIGIN =
  "(?:req|request)\\.(?:get)?headers?(?:\\.get\\s*\\(\\s*|\\s*\\[\\s*|\\.|\\s*\\(\\s*)[\"'`]?origin\\b|\\$http_origin";

const NETWORK_EXPOSURE_RULES: PatternRule[] = [
  // --- Listeners ------------------------------------------------------------
  {
    scanner: "network-exposure",
    id: "bind-all-interfaces",
    title: "Server binds to all network interfaces (0.0.0.0)",
    severity: "low",
    // Node `server.listen(port, "0.0.0.0")` / `listen({ host: "0.0.0.0" })`,
    // Python `app.run(host="0.0.0.0")` / `uvicorn.run(..., host="0.0.0.0")`, the
    // uvicorn / gunicorn / hypercorn / daphne / waitress / `flask run` command
    // line, Django `runserver 0.0.0.0:…`, and Go `ListenAndServe(":8080")`,
    // `net.Listen("tcp", ":8080")`, gin `r.Run(":8080")` (an empty host is every
    // interface).
    regex:
      /\.listen\s*\([^)\n]{0,120}["'`]0\.0\.0\.0["'`]|\.run\s*\([^)\n]{0,160}\bhost\s*=\s*["']0\.0\.0\.0["']|\b(?:uvicorn|gunicorn|hypercorn|daphne|waitress-serve|flask\s+run)\b[^\n]{0,160}?\s(?:--host|--bind|--listen|-b)(?:\s+|=)["']?0\.0\.0\.0\b|\brunserver\s+0\.0\.0\.0\b|\bListenAndServe(?:TLS)?\s*\(\s*"(?:0\.0\.0\.0)?:\d*"|\bnet\.Listen\s*\(\s*"tcp[46]?"\s*,\s*"(?:0\.0\.0\.0)?:\d*"|\.Run\s*\(\s*"(?:0\.0\.0\.0)?:\d+"/g,
    fix: "Bind to 127.0.0.1 (or one named interface) and put a reverse proxy in front. Read the host from configuration so only the container or deploy config sets 0.0.0.0.",
    // Inside a container 0.0.0.0 is required for the published port to work.
    pathExcludes: BIND_ALL_PATH_EXCLUDES,
    skipCommentLines: true,
  },

  // --- Debug modes ----------------------------------------------------------
  {
    scanner: "network-exposure",
    id: "flask-debug-enabled",
    title: "Flask / Werkzeug debug mode enabled in code",
    severity: "medium",
    languages: ["python"],
    // Group 1 is the call's argument list: debug together with a 0.0.0.0 host
    // puts the interactive debugger on the network, which is high.
    regex:
      /(?<!\basyncio)\.run\s*\(([^)\n]{0,160}?\bdebug\s*=\s*True\b[^)\n]{0,160})|\bapp\.(?:debug\s*=\s*True\b|config\s*\[\s*["']DEBUG["']\s*\]\s*=\s*True\b)/g,
    classify: (value) => (value.includes("0.0.0.0") ? "high" : "medium"),
    fix: "The Werkzeug debugger runs arbitrary Python for anyone who reaches an error page. Read debug from the environment (FLASK_DEBUG) and keep it off outside local development.",
    pathExcludes: DEV_SETTINGS_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "django-debug-true",
    title: "Django DEBUG = True in a production settings module",
    severity: "medium",
    languages: ["python"],
    regex: /^\s*DEBUG\s*=\s*True\b/g,
    fix: "DEBUG pages leak settings, SQL and stack traces. Set `DEBUG = False` in production settings, or read it from the environment with a False default.",
    // Only `settings.py`, `settings_<env>.py` and `settings/<env>.py`, and not
    // local / dev / test settings, where DEBUG = True is the point of the file.
    pathExcludes: NOT_PRODUCTION_SETTINGS_PATH,
  },
  {
    scanner: "network-exposure",
    id: "express-errorhandler-middleware",
    title: "Express errorhandler middleware (stack traces sent to clients)",
    severity: "low",
    languages: ["javascript"],
    // The lower-case npm `errorhandler` package only; a project's own
    // `errorHandler` is not this. A file that mentions NODE_ENV or a
    // "development" check is assumed to guard it, as the package README does.
    regex: /\.use\s*\(\s*errorhandler\s*\(/g,
    unlessInFile: /\bNODE_ENV\b|["'`]development["'`]|\bisDev(?:elopment)?\b/,
    fix: "errorhandler renders full stack traces to the client. Register it only when NODE_ENV is development, and return a generic error page otherwise.",
    pathExcludes: TEST_PATH,
  },

  // --- CORS -----------------------------------------------------------------
  // A wildcard origin on its own is how public APIs work and is not reported.
  // What matters is a wildcard or reflected origin *with* credentials: either
  // the library echoes the caller's Origin (any site can read authenticated
  // responses), or it sends `*`, which browsers refuse with credentials.
  {
    scanner: "network-exposure",
    id: "cors-any-origin-with-credentials",
    title: "CORS options allow any origin together with credentials",
    severity: "high",
    languages: ["javascript"],
    // `cors({ origin: true, credentials: true })`, NestJS `enableCors`,
    // @fastify/cors, socket.io `cors:` — the two keys often sit on separate
    // lines of one options object, so credentials is a file-level gate.
    // `origin: true` reflects the request Origin (high); `origin: "*"` is sent
    // literally and rejected by browsers with credentials (medium).
    regex: /\borigin\s*:\s*(true\b|["'`]\*["'`])/g,
    requiresInFile: /\bcredentials\s*:\s*true\b/,
    classify: (value) => (value === "true" ? "high" : "medium"),
    fix: "List trusted origins explicitly (`origin: [\"https://app.example.com\"]`) when credentials are allowed; never reflect or wildcard the origin.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "cors-header-any-origin-with-credentials",
    title: "Access-Control-Allow-Origin wildcard or reflected, with Allow-Credentials true",
    severity: "high",
    // Raw headers in any language or server config: Node `setHeader`, Flask
    // `response.headers[...]`, nginx `add_header`. Group 1 is the origin value:
    // a reflected request Origin is high, `*` (refused by browsers alongside
    // credentials) is medium.
    regex: new RegExp(
      `Access-Control-Allow-Origin["'\`]?\\s*\\]?\\s*(?:[,:=]\\s*|\\s+)["'\`]?(\\*|${REFLECTED_ORIGIN})`,
      "gi",
    ),
    requiresInFile: /Access-Control-Allow-Credentials["'`]?\s{0,20}\]?\s{0,20}(?:[,:=]\s{0,20}|\s)["'`]?true\b/i,
    classify: (value) => (value === "*" ? "medium" : "high"),
    fix: "Compare the request Origin against an allowlist and echo it only on a match (with `Vary: Origin`); never send credentials with `*` or an unchecked Origin.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "flask-cors-any-origin-with-credentials",
    title: "Flask-CORS supports_credentials with any origin",
    severity: "high",
    languages: ["python"],
    // Flask-CORS defaults `origins` to "*" and, with supports_credentials,
    // echoes the caller's Origin. Reported when no `origins=` / `resources=`
    // is given, or it is "*" / ["*"].
    regex:
      /\b(?:CORS|cross_origin)\s*\((?=[^)\n]*\bsupports_credentials\s*=\s*True\b)(?![^)\n]*\b(?:origins|resources)\s*=\s*(?!["']\*["']|\[\s*["']\*["']\s*\]))/g,
    fix: "Pass an explicit `origins=[\"https://app.example.com\"]` whenever supports_credentials=True.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "starlette-cors-any-origin-with-credentials",
    title: "FastAPI / Starlette CORSMiddleware allow_origins=[\"*\"] with allow_credentials=True",
    severity: "high",
    languages: ["python"],
    // Starlette answers a credentialed request from any origin by echoing it.
    regex: /\ballow_origins\s*=\s*\[\s*["']\*["']\s*\]/g,
    requiresInFile: /\ballow_credentials\s*=\s*True\b/,
    fix: "List trusted origins in allow_origins when allow_credentials=True.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "django-cors-allow-all-with-credentials",
    title: "django-cors-headers allows all origins with credentials",
    severity: "high",
    languages: ["python"],
    // With both set, django-cors-headers echoes the request Origin.
    regex: /^\s*CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=\s*True\b/g,
    requiresInFile: /^[ \t]*CORS_ALLOW_CREDENTIALS[ \t]*=[ \t]*True\b/m,
    fix: "Replace CORS_ALLOW_ALL_ORIGINS with an explicit CORS_ALLOWED_ORIGINS list when CORS_ALLOW_CREDENTIALS is on.",
    pathExcludes: DEV_SETTINGS_PATH,
  },
  {
    scanner: "network-exposure",
    id: "go-cors-any-origin-with-credentials",
    title: "Go CORS config allows all origins with AllowCredentials",
    severity: "high",
    languages: ["go"],
    // rs/cors `AllowedOrigins: []string{"*"}` echoes the Origin when
    // credentials are on (high); gin-contrib `AllowAllOrigins: true` /
    // `AllowOrigins: []string{"*"}` sends `*` (medium).
    regex:
      /\b(AllowAllOrigins\s*:\s*true\b|AllowedOrigins\s*:\s*\[\]string\s*\{\s*"\*"\s*\}|AllowOrigins\s*:\s*\[\]string\s*\{\s*"\*"\s*\})/g,
    requiresInFile: /\bAllowCredentials\s*:\s*true\b/,
    classify: (value) => (value.startsWith("AllowedOrigins") ? "high" : "medium"),
    fix: "List trusted origins explicitly when AllowCredentials is true.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },

  // --- Cleartext transport --------------------------------------------------
  {
    scanner: "network-exposure",
    id: "cleartext-http-request",
    title: "Cleartext http:// URL to a remote host in a client call or API base URL",
    severity: "medium",
    // Only a dotted DNS name with an alphabetic TLD counts as remote: loopback,
    // IP literals, single-label service names, `.local` / `.internal` / `.test`
    // and example.com are all skipped.
    regex: new RegExp(
      `(?:${HTTP_CLIENT_CALL}|${BASE_URL_KEY})http://(?!${NON_REMOTE_HOST})${REMOTE_HOST}`,
      "gi",
    ),
    fix: "Use https://. A cleartext hop exposes request bodies, tokens and cookies to anyone on the path, and lets them alter the response.",
    // XML namespaces, JSON-Schema ids and DTDs are identifiers, not requests.
    lineExcludes: /xmlns|\$schema|\bschemas?\.|w3\.org|json-schema\.org|purl\.org|<!DOCTYPE/i,
    pathExcludes: new RegExp(`${TEST_PATH.source}|${DOC_PATH.source}`, "i"),
    skipCommentLines: true,
  },

  // --- Cookies --------------------------------------------------------------
  {
    scanner: "network-exposure",
    id: "cookie-flag-disabled",
    title: "Cookie Secure or HttpOnly flag explicitly set to false",
    severity: "medium",
    languages: ["javascript"],
    // `secure: false` is also an SMTP / TLS / database option, so the file must
    // be about cookies and the line must not be about those. Group 1 is the
    // flag: Secure off is medium, HttpOnly off is low.
    regex: /\b(secure|httpOnly)\s*:\s*false\b/g,
    requiresInFile: /\bcookies?\s*[:.(=[]|\bset-?cookie\b|express-session|cookie-session/i,
    // A CSRF / XSRF token cookie must be readable by script (httpOnly: false).
    lineExcludes: /smtp|mail|\btls\b|\bssl\b|socket|redis|mongo|postgres|mysql|proxy|xsrf|csrf/i,
    classify: (value) => (value === "secure" ? "medium" : "low"),
    fix: "Set `secure: true` and `httpOnly: true` on session cookies (behind a TLS-terminating proxy, also `app.set(\"trust proxy\", 1)`).",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "python-cookie-flag-disabled",
    title: "Session cookie Secure or HttpOnly set to False (Django / Flask)",
    severity: "medium",
    languages: ["python"],
    // Django / Flask settings, `app.config["…"] = False`, and
    // `response.set_cookie(..., secure=False)`. Group 1 (settings name) or the
    // whole match decides: an HttpOnly flag is low, Secure is medium.
    // CSRF_COOKIE_HTTPONLY = False is Django's default (script reads the token).
    regex:
      /\b((?:SESSION|REMEMBER)_COOKIE_(?:SECURE|HTTPONLY)|CSRF_COOKIE_SECURE)["']?\s*\]?\s*[=:]\s*False\b|\bset_cookie\s*\([^)\n]*\b(?:secure|httponly)\s*=\s*False\b/g,
    classify: (value) => (/httponly\s*=\s*False|_HTTPONLY$/i.test(value) ? "low" : "medium"),
    fix: "Set SESSION_COOKIE_SECURE / SESSION_COOKIE_HTTPONLY to True in production settings, and pass secure=True, httponly=True to set_cookie.",
    // Local / dev / test settings run over plain http on purpose.
    pathExcludes: DEV_SETTINGS_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "go-cookie-flag-disabled",
    title: "Go http.Cookie Secure or HttpOnly set to false",
    severity: "medium",
    languages: ["go"],
    regex: /\b(Secure|HttpOnly)\s*:\s*false\b/g,
    requiresInFile: /\bhttp\.Cookie\b|\bsessions\.Options\b|\bCookieStore\b/,
    classify: (value) => (value === "Secure" ? "medium" : "low"),
    fix: "Set Secure: true and HttpOnly: true on session cookies.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },

  // --- SSRF shape -----------------------------------------------------------
  // The request value must be the *start* of the URL argument (bare, wrapped in
  // `String(` / `new URL(`, or at the head of a template). A fixed host with
  // input only in the path or query (`fetch(\`/api/${req.query.id}\`)`) is not
  // reported. Same line only: `const u = req.query.url; fetch(u)` is a miss.
  {
    scanner: "network-exposure",
    id: "ssrf-request-input-js",
    title: "Outbound HTTP request to a URL taken from request input (SSRF)",
    severity: "high",
    languages: ["javascript"],
    regex:
      /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.(?:get|post|put|patch|delete|head|stream))?|needle(?:\.\w+)?|superagent\.(?:get|post|put|patch|delete|head)|request(?:\.(?:get|post|put|patch|delete|head))?|https?\.(?:get|request))\s*\(\s*(?:\{\s*url\s*:\s*)?(?:(?:String|decodeURIComponent|decodeURI)\s*\(\s*|new\s+URL\s*\(\s*)?(?:`\$\{\s*)?(?:req|request|ctx(?:\.request)?)\.(?:query|body|params)\b/g,
    fix: "Never fetch a caller-supplied URL directly. Map input to an allowlisted host, resolve it, and reject private, loopback and link-local addresses (including after redirects).",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "ssrf-request-input-python",
    title: "Outbound HTTP request to a URL taken from request input (SSRF)",
    severity: "high",
    languages: ["python"],
    // `session.get(` / `client.get(` are left out: Flask's `session` is a dict
    // and Django's test `client` is not an outbound request.
    regex:
      /\b(?:requests\.(?:get|post|put|patch|delete|head|request)|httpx\.(?:get|post|put|patch|delete|head|request|stream)|(?:urllib\.request\.)?urlopen|urllib3\.request)\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?(?:url\s*=\s*)?(?:str\s*\(\s*)?(?:f["']\{\s*)?request\.(?:args|GET|POST|form|values|json|data|query_params)\b/g,
    fix: "Never fetch a caller-supplied URL directly. Map input to an allowlisted host, resolve it, and reject private, loopback and link-local addresses (including after redirects).",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "ssrf-request-input-go",
    title: "Outbound HTTP request to a URL taken from request input (SSRF)",
    severity: "high",
    languages: ["go"],
    // net/http request values and gin's `c.Query(` / `c.PostForm(` / `c.Param(`.
    regex:
      /\b(?:http|\w*[Cc]lient)\.(?:Get|Post|PostForm|Head|NewRequest(?:WithContext)?)\s*\(\s*(?:ctx\s*,\s*|[\w.]+\(\)\s*,\s*)?(?:(?:"[A-Z]+"|http\.Method\w+)\s*,\s*)?(?:r\.(?:URL\.Query\(\)\.Get|FormValue|PostFormValue|Form\.Get|PostForm\.Get)|c\.(?:Query|DefaultQuery|PostForm|Param))\s*\(/g,
    fix: "Never fetch a caller-supplied URL directly. Parse it, allowlist the host, and use a dialer that refuses private, loopback and link-local addresses.",
    pathExcludes: TEST_PATH,
    skipCommentLines: true,
  },
  {
    scanner: "network-exposure",
    id: "ssrf-request-input-dotnet",
    title: "Outbound HttpClient request to a URL taken from request input (SSRF)",
    severity: "high",
    // C# is not a tagged language; the `Request.Query[` / `Request.Form[`
    // shape is specific enough to run everywhere.
    regex:
      /\b\w*[Cc]lient\.(?:GetAsync|GetStringAsync|GetStreamAsync|GetByteArrayAsync|PostAsync|PutAsync|DeleteAsync)\s*\(\s*(?:new\s+Uri\s*\(\s*)?Request\.(?:Query|Form)\s*\[/g,
    fix: "Never fetch a caller-supplied URL directly. Allowlist the host and reject private, loopback and link-local addresses before calling HttpClient.",
    pathExcludes: TEST_PATH,
  },
];

// ---------------------------------------------------------------------------
// Path-based rules (matched against the file path, not the contents)
// ---------------------------------------------------------------------------

export type PathRule = {
  scanner: BuiltinScannerName;
  id: string;
  title: string;
  severity: Severity;
  regex: RegExp;
  fix: string;
};

export const PATH_RULES: PathRule[] = [
  {
    scanner: "gitleaks-replacement",
    id: "committed-private-key-file",
    title: "Private key / keystore file committed to the repo",
    severity: "high",
    regex: /(?:^|\/)(?:id_(?:rsa|dsa|ecdsa|ed25519)|[^/]+\.(?:pem|key|p12|pfx|jks|keystore|ppk))$/i,
    fix: "Remove the file, purge it from git history, re-issue the key pair, and keep keys outside the working tree.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "committed-env-file",
    title: "Environment file committed to the repo",
    severity: "medium",
    regex: /(?:^|\/)\.env(?:\.[A-Za-z0-9_-]+)?$/,
    fix: "Delete from the repo, add `.env*` to .gitignore, and keep only a committed `.env.example` / `.env.schema`.",
  },
  {
    scanner: "gitleaks-replacement",
    id: "committed-credentials-file",
    title: "Credentials file committed to the repo",
    severity: "high",
    regex:
      /(?:^|\/)(?:\.netrc|\.pypirc|\.dockercfg|credentials(?:\.json|\.yml|\.yaml)?|service[-_]account[^/]*\.json|kubeconfig)$/i,
    fix: "Remove the file and purge from history; rotate every credential it contained.",
  },
];

/** Path rules exclude documented templates — `.env.example` teaches, it does not leak. */
export const PATH_RULE_EXCLUDE = /(?:\.example$|\.sample$|\.template$|\.schema$|\.dist$)/i;

// ---------------------------------------------------------------------------
// Catalog
// ---------------------------------------------------------------------------

export const PATTERN_RULES: PatternRule[] = [
  ...SECRET_RULES,
  ...CUSTOM_PATTERN_RULES,
  ...PATH_TRAVERSAL_RULES,
  ...HARDCODED_IP_RULES,
  ...WEAK_CRYPTO_RULES,
  ...NETWORK_EXPOSURE_RULES,
];

/** Rule ids owned by a scanner family, for the report's Scanner Detail section. */
export function rulesForScanner(scanner: BuiltinScannerName): string[] {
  return [
    ...PATTERN_RULES.filter((r) => r.scanner === scanner).map((r) => r.id),
    ...PATH_RULES.filter((r) => r.scanner === scanner).map((r) => r.id),
    // Structural (JSON-aware) family: its checks live in agent-config.ts.
    ...AGENT_CONFIG_RULES.filter((r) => r.scanner === scanner).map((r) => r.id),
  ];
}

/** Fix guidance by full ruleId (`<scanner>/<id>`), for the report's Fix Guide. */
export const RULE_FIX_INDEX: Record<string, string> = Object.fromEntries([
  ...PATTERN_RULES.map((r) => [`${r.scanner}/${r.id}`, r.fix] as const),
  ...PATH_RULES.map((r) => [`${r.scanner}/${r.id}`, r.fix] as const),
  ...AGENT_CONFIG_RULES.map((r) => [`${r.scanner}/${r.id}`, r.fix] as const),
]);
