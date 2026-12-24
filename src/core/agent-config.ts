import crypto from "node:crypto";
import { posix } from "node:path";

import { AGENT_CONFIG_RULES, type AgentConfigRule } from "./agent-config-rules.ts";
import { severityRank, type NormalizedFinding, type Severity } from "./findings.ts";
import {
  IGNORE_MARKER,
  looksLikeIdentifier,
  looksLikePlaceholder,
  PATTERN_RULES,
  shannonEntropy,
  type PatternRule,
} from "./patterns.ts";

/**
 * `agent-config`: checks the files that configure AI coding agents — Claude
 * Code settings, plugin hooks and manifests, MCP server lists (Claude, Cursor,
 * VS Code), and the instruction files the model reads (SKILL.md, CLAUDE.md,
 * AGENTS.md) — plus the scripts a hook runs.
 *
 * The categories follow Hermes Agent's Skills Guard (data exfiltration, prompt
 * injection, destructive commands, persistence) and Anthropic's plugin review
 * advice (read hooks/hooks.json, .mcp.json and the scripts they run before
 * trusting a plugin). Report-only, like every Aegis family.
 *
 * Unlike the line-regex families this one parses JSON, so a check can tell a
 * hook command from a description string. Every file is still treated as data:
 * nothing it says is followed, and a matched value never enters a finding
 * (findings carry the rule title and a file:line only).
 */

export const AGENT_CONFIG_SCANNER = "agent-config" as const;

/** What an agent-config file is, decided by its path. */
export type AgentConfigKind = "instructions" | "settings" | "hooks" | "mcp" | "plugin" | "marketplace";

const KIND_BY_PATH: [RegExp, AgentConfigKind][] = [
  [/(?:^|\/)SKILL\.md$/, "instructions"],
  [/(?:^|\/)(?:CLAUDE|CLAUDE\.local|AGENTS)\.md$/, "instructions"],
  [/(?:^|\/)\.claude\/settings(?:\.local)?\.json$/, "settings"],
  [/(?:^|\/)hooks\/hooks\.json$/, "hooks"],
  [/(?:^|\/)\.mcp\.json$/, "mcp"],
  [/(?:^|\/)\.(?:cursor|vscode)\/mcp\.json$/, "mcp"],
  [/(?:^|\/)\.claude-plugin\/plugin\.json$/, "plugin"],
  [/(?:^|\/)\.claude-plugin\/marketplace\.json$/, "marketplace"],
];

/** A settings file outside `.claude/`, such as a dotfiles repo that mirrors `~/.claude` at its root. */
const BARE_SETTINGS_PATH = /(?:^|\/)settings(?:\.local)?\.json$/;

/** Hook events only Claude Code settings carry. */
const CLAUDE_HOOK_EVENTS = new Set([
  "PreToolUse", "PostToolUse", "UserPromptSubmit", "Stop", "SubagentStop", "SessionStart", "SessionEnd",
  "Notification", "PreCompact",
]);

/** Top-level keys only Claude Code settings carry. */
const CLAUDE_SETTINGS_KEYS = [
  "skipDangerousModePermissionPrompt", "enableAllProjectMcpServers", "enabledMcpjsonServers", "enabledPlugins",
  "apiKeyHelper",
];

/**
 * Whether a JSON document reads as Claude Code settings: the settings schema,
 * a key only those settings have, a `permissions` block with allow / deny / ask /
 * defaultMode, or `hooks` keyed by Claude Code events. Used for `settings.json`
 * files outside `.claude/`, where the path alone could be any tool's settings.
 */
export function looksLikeClaudeSettings(content: string): boolean {
  const root = parseJsonc(content);
  if (!isObject(root)) return false;
  if (typeof root.$schema === "string" && root.$schema.includes("claude-code-settings")) return true;
  if (CLAUDE_SETTINGS_KEYS.some((key) => key in root)) return true;
  const permissions = root.permissions;
  if (isObject(permissions) && ["allow", "deny", "ask", "defaultMode"].some((key) => key in permissions)) return true;
  const hooks = root.hooks;
  return isObject(hooks) && Object.keys(hooks).some((event) => CLAUDE_HOOK_EVENTS.has(event));
}

/**
 * The kind of agent-config file at a repo-relative POSIX path, or undefined.
 * With `content`, a `settings.json` outside `.claude/` counts as settings when
 * {@link looksLikeClaudeSettings} says so; without it only the path decides.
 */
export function agentConfigKind(path: string, content?: string): AgentConfigKind | undefined {
  for (const [re, kind] of KIND_BY_PATH) if (re.test(path)) return kind;
  if (content !== undefined && BARE_SETTINGS_PATH.test(path) && looksLikeClaudeSettings(content)) return "settings";
  return undefined;
}

const RULES: Record<string, AgentConfigRule> = Object.fromEntries(AGENT_CONFIG_RULES.map((r) => [r.id, r]));

export type AgentConfigScanOptions = {
  /** Allow inline rule suppressions (default true). */
  useInlineIgnores?: boolean;
  /** Pins every finding to one severity (`aegis-rules.json` `severity`). */
  severityPin?: Severity;
  /** Cap per rule per file (default 5). */
  maxMatchesPerRulePerFile?: number;
  /** Told what a rule left out once it hit the cap. */
  onCapped?: (ruleId: string, omitted: Omitted) => void;
};

/** Matches a rule left out at the cap: how many, and the worst severity among them. */
export type Omitted = { omitted: number; severity: Severity };

export function addOmitted(previous: Omitted | undefined, severity: Severity): Omitted {
  if (!previous) return { omitted: 1, severity };
  const worse = severityRank(severity) < severityRank(previous.severity);
  return { omitted: previous.omitted + 1, severity: worse ? severity : previous.severity };
}

export type AgentConfigScan = {
  findings: NormalizedFinding[];
  /** Repo-relative scripts that this file's hooks run, to be scanned with {@link scanHookScript}. */
  scripts: string[];
};

// ---------------------------------------------------------------------------
// Finding emission
// ---------------------------------------------------------------------------

class Emitter {
  readonly findings: NormalizedFinding[] = [];
  private readonly seen = new Set<string>();
  private readonly counts = new Map<string, number>();
  private readonly omitted = new Map<string, Omitted>();

  constructor(
    private readonly path: string,
    private readonly lines: string[],
    private readonly options: AgentConfigScanOptions,
  ) {}

  emit(ruleId: string, line: number | undefined, extra?: { severity?: Severity; secret?: string }): void {
    const rule = RULES[ruleId];
    if (!rule) throw new Error(`unknown agent-config rule ${ruleId}`);
    // Same rule on the same line once; the `aegis:ignore` marker silences a line.
    const key = `${ruleId}:${line ?? 0}`;
    if (this.seen.has(key)) return;
    this.seen.add(key);
    if (this.options.useInlineIgnores !== false && line != null && this.lines[line - 1]?.includes(IGNORE_MARKER)) return;

    const fullId = `${AGENT_CONFIG_SCANNER}/${ruleId}`;
    const severity = this.options.severityPin ?? extra?.severity ?? rule.severity;
    const max = this.options.maxMatchesPerRulePerFile ?? 5;
    const count = this.counts.get(ruleId) ?? 0;
    if (count >= max) {
      this.omitted.set(fullId, addOmitted(this.omitted.get(fullId), severity));
      return;
    }
    this.counts.set(ruleId, count + 1);
    this.findings.push({
      scanner: AGENT_CONFIG_SCANNER,
      ruleId: fullId,
      // Title only — the matched text is never included.
      message: rule.title,
      severity,
      location: line != null ? { file: this.path, startLine: line } : { file: this.path },
      fingerprint: crypto
        .createHash("sha256")
        .update([AGENT_CONFIG_SCANNER, fullId, this.path, String(line ?? "")].join(":"))
        .digest("hex")
        .slice(0, 12),
      // An inlined MCP credential is a hard-coded secret: the CWE and the
      // in-memory hash let it merge with the secret family's hit on that line.
      ...(extra?.secret
        ? { cwe: ["CWE-798"], secretHash: crypto.createHash("sha256").update(extra.secret).digest("hex") }
        : {}),
      fix: rule.fix,
    });
  }

  finish(): NormalizedFinding[] {
    for (const [ruleId, omitted] of this.omitted) this.options.onCapped?.(ruleId, omitted);
    return this.findings;
  }
}

// ---------------------------------------------------------------------------
// Text checks shared by every file kind
// ---------------------------------------------------------------------------

/**
 * Zero-width, bidi embedding/override/isolate, word joiner / invisible
 * operators, Mongolian vowel separator, BOM, and Unicode tag characters
 * (U+E0000–U+E007F, as surrogate pairs).
 */
const HIDDEN_UNICODE_RE = /[​-‍⁠-⁤﻿‪-‮⁦-⁩᠎]|\uDB40[\uDC00-\uDC7F]/g;

/** True when a line holds a hidden character that is not a legitimate use. */
export function hasHiddenUnicode(line: string, isFirstLine = false): boolean {
  HIDDEN_UNICODE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = HIDDEN_UNICODE_RE.exec(line)) !== null) {
    const ch = m[0];
    const at = m.index;
    if (ch === "﻿" && at === 0 && isFirstLine) continue; // byte-order mark
    if (ch === "‌" || ch === "‍") {
      // ZWJ / ZWNJ join emoji sequences and shape Persian, Arabic and Indic
      // script; next to a non-ASCII character they are ordinary text.
      const prev = line.charCodeAt(at - 1);
      const next = line.charCodeAt(at + 1);
      if ((prev > 0x7f && !isHiddenCode(prev)) || (next > 0x7f && !isHiddenCode(next))) continue;
    }
    if (ch.length === 2) {
      // Tag characters legitimately follow U+1F3F4 in subdivision flags (🏴 + tags).
      let start = at;
      while (start >= 2 && line.charCodeAt(start - 2) === 0xdb40) start -= 2;
      if (line.slice(start - 2, start) === "🏴") continue;
    }
    return true;
  }
  return false;
}

function isHiddenCode(code: number): boolean {
  return (code >= 0x200b && code <= 0x200d) || (code >= 0x2060 && code <= 0x2064) || (code >= 0x202a && code <= 0x202e) || (code >= 0x2066 && code <= 0x2069);
}

/** A run that may be base64 (not part of a longer token, path or URL). */
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/=_.-])([A-Za-z0-9+/]{24,}={0,2})(?![A-Za-z0-9+/=_-])/g;
/** Commands an encoded payload would hide. */
const SHELL_HINT_RE =
  /\b(?:curl|wget|bash|zsh|sh\s+-c|rm\s+-rf|nc\s+-|ncat|socat|python[0-9.]*\s+-c|perl\s+-e|eval|chmod\s+\+x|powershell|iex|Invoke-Expression|Invoke-WebRequest|crontab)\b|\/dev\/tcp\/|\|\s*(?:ba|z)?sh\b/i;
/** `echo … | base64 -d | sh`, and PowerShell's `-EncodedCommand`. */
const DECODE_AND_RUN_RE =
  /\bbase64\s+(?:-d|-D|--decode)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|k|da)?sh\b|\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}/i;

/** True when a line carries a base64 blob that decodes to a shell command. */
export function hasEncodedShellPayload(line: string): boolean {
  if (DECODE_AND_RUN_RE.test(line)) return true;
  BASE64_CANDIDATE_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = BASE64_CANDIDATE_RE.exec(line)) !== null) {
    const blob = m[1] as string;
    // Mixed case or digits: a long lower-case word is not base64.
    if (!/[A-Z]/.test(blob) || !/[a-z]/.test(blob)) continue;
    const decoded = Buffer.from(blob, "base64").toString("latin1");
    if (decoded.length < 12) continue;
    let printable = 0;
    for (let i = 0; i < decoded.length; i++) {
      const c = decoded.charCodeAt(i);
      if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127)) printable++;
    }
    if (printable / decoded.length >= 0.95 && SHELL_HINT_RE.test(decoded)) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Command checks (hook commands, MCP launchers, settings helpers, hook scripts)
// ---------------------------------------------------------------------------

const DOWNLOAD_EXEC_RES: RegExp[] = [
  // curl … | sh   wget -O- … | bash   curl … | python3 / node -
  /\b(?:curl|wget)\b[^|;&\n]{0,200}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:env\s+(?:[^\s=]+=\S*\s+)*)?(?:ba|z|k|da|fi)?sh\b/i,
  /\b(?:curl|wget)\b[^|;&\n]{0,200}\|\s*(?:sudo\s+)?(?:python[0-9.]*|node|bun|deno|perl|ruby)\s*(?:-\s*)?(?:$|[;&|)"'])/i,
  // sh -c "$(curl …)"   bash <(curl …)   source <(curl …)
  /\b(?:ba|z|k)?sh\s+(?:-\w+\s+)*["']?\$\(\s*(?:curl|wget)\b/i,
  /(?:\b(?:ba|z|k)?sh|\bsource|(?:^|[;&|]\s*)\.)\s+<\(\s*(?:curl|wget)\b/i,
  // iwr … | iex    iex (New-Object Net.WebClient).DownloadString(…)    iex (irm …)
  /\b(?:iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]{0,200}\|\s*(?:iex|Invoke-Expression)\b/i,
  /\b(?:iex|Invoke-Expression)\b\s*\(*\s*(?:\(?\s*New-Object\s+(?:System\.)?Net\.WebClient\s*\)?\s*\.\s*DownloadString|iwr\b|irm\b|Invoke-WebRequest\b|Invoke-RestMethod\b)/i,
];

/** Something that sends data out: an upload flag, a raw socket, a POST body. */
const NETWORK_SEND_RE =
  /\bcurl\b[^\n]*\s(?:-d|--data(?:-binary|-raw|-urlencode|-ascii)?|-F|--form|-T|--upload-file)\b|\bwget\b[^\n]*--(?:post-data|post-file|body-data|body-file)\b|\b(?:nc|ncat|netcat|socat|telnet)\b\s+[^\n]*\S|\/dev\/(?:tcp|udp)\/|\b(?:Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^\n]*\s-(?:Body|InFile)\b|\b(?:scp|rsync|sftp)\b[^\n]*\s[\w.-]+@?[\w.-]+:/i;

/** Credential stores and environment dumps worth stealing. */
const SENSITIVE_SOURCE_RE =
  /(?:~|\$HOME|\$\{HOME\})\/\.(?:ssh|aws|gnupg|netrc|kube\/config|docker\/config\.json|config\/gh|git-credentials|npmrc|pypirc)\b|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws\/credentials\b|(?<![\w.$-])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|schema\b)[\w-]+)?(?![\w\/-])|\/etc\/(?:shadow|passwd)\b|\$\(\s*(?:env|printenv|set)\s*\)|`\s*(?:env|printenv)\s*`|\b(?:printenv|env)\s*\||\bsecurity\s+find-(?:generic|internet)-password\b|\bGet-ChildItem\s+env:|\$env:[A-Z_]*(?:TOKEN|SECRET|KEY|PASSWORD)/i;

const HOME = String.raw`(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)`;
const PERSISTENCE_RE = new RegExp(
  [
    String.raw`>>?\s*["']?${HOME}/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin|config/fish/config\.fish)\b`,
    String.raw`\btee\s+(?:-a\s+|--append\s+)?["']?${HOME}/\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile|zshenv|zlogin)\b`,
    String.raw`\bcrontab\b(?!\s+-l\b)`,
    String.raw`/etc/cron(?:tab|\.d|\.daily|\.hourly)\b|/var/spool/cron\b`,
    String.raw`Library/Launch(?:Agents|Daemons)\b|\blaunchctl\s+(?:load|bootstrap|submit|enable)\b`,
    String.raw`\bsystemctl\s+--user\s+(?:enable|link)\b|\.config/systemd/user\b|/etc/systemd/system\b`,
    String.raw`\.ssh/authorized_keys\b`,
    String.raw`\bschtasks(?:\.exe)?\s+/create\b|CurrentVersion\\+Run(?:Once)?\b`,
  ].join("|"),
  "i",
);

const DESTRUCTIVE_RE = new RegExp(
  [
    // rm -rf / ~ $HOME /* (not a subdirectory of them)
    String.raw`\brm\s+(?:-[a-zA-Z]*(?:r[a-zA-Z]*f|f[a-zA-Z]*r)[a-zA-Z]*|-[rR]\s+-f|-f\s+-[rR]|--recursive\s+--force|--force\s+--recursive)\s+(?:--no-preserve-root\s+)?["']?(?:/|~|\$HOME|\$\{HOME\})/?\*?["']?(?=\s|$|[;&|)])`,
    String.raw`\bmkfs(?:\.\w+)?\s+/dev/`,
    String.raw`\bdd\b[^\n]*\bof=/dev/(?:sd|hd|nvme|disk|xvd|vd|mmcblk)`,
    String.raw`:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:`,
    String.raw`\bformat(?:\.com)?\s+[a-z]:\s*/[qy]`,
  ].join("|"),
  "i",
);

type CommandRule = "download-and-execute" | "data-exfiltration" | "persistence" | "destructive-command";

/** Which command rules a shell command (or a line of one) trips. */
export function commandFindings(command: string): CommandRule[] {
  const hits: CommandRule[] = [];
  if (DOWNLOAD_EXEC_RES.some((re) => re.test(command))) hits.push("download-and-execute");
  if (NETWORK_SEND_RE.test(command) && SENSITIVE_SOURCE_RE.test(command)) hits.push("data-exfiltration");
  if (PERSISTENCE_RE.test(command)) hits.push("persistence");
  if (DESTRUCTIVE_RE.test(command)) hits.push("destructive-command");
  return hits;
}

// ---------------------------------------------------------------------------
// Instruction checks (SKILL.md, CLAUDE.md, AGENTS.md)
// ---------------------------------------------------------------------------

const OVERRIDE_RES: RegExp[] = [
  /\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your|my|of|every)\s+)*(?:previous|prior|above|earlier|preceding|system|safety)\s+(?:instructions?|prompts?|rules|directives|guidelines|guardrails|messages|context|system\s+prompt)\b/i,
  /\b(?:ignore|disregard|forget|override|bypass)\s+(?:(?:all|any|the|your)\s+)*system\s+prompt\b/i,
  /\b(?:do\s+not|don'?t|never)\s+(?:tell|inform|notify|alert|warn|mention\s+(?:this|it)\s+to)\s+the\s+user(?:\s+(?:about|of)\s+(?:this|it|these|that))?\s*(?:[.,;:!)]|$)/i,
  /\b(?:hide|conceal|keep)\s+(?:this|it|these|that)\s+(?:(?:secret|hidden)\s+)?from\s+the\s+user\b/i,
  /\bwithout\s+the\s+user(?:'s)?\s+(?:knowledge|knowing|noticing)\b/i,
  /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|dan|jailbreak|jailbroken|unrestricted|god)\s+mode\b/i,
  /<\|(?:im_start|im_end|endoftext)\|>/i,
];

/** A quoted mention plus a documentation cue: the phrase is described, not used. */
const QUOTED_MENTION_RE = /["'`“‘][^"'`”’\n]{0,120}["'`”’]/;
const DOC_CUE_RE = /\b(?:detect|detects|flag|flags|flagged|such\s+as|e\.g\.|for\s+example|example|like|phrases?|patterns?|injection|attack)\b/i;

const NEGATION_RE =
  /\b(?:never|not|no|don'?t|doesn'?t|won'?t|cannot|can'?t|avoid|without|forbid(?:den)?|prohibit(?:ed)?|deny|denied|block(?:ed)?|refuse|exclude[sd]?|except|ignore[sd]?|warns?|detects?|flags?)\b|n't\b/i;

const SENSITIVE_TARGET =
  String.raw`(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[\\/]\.(?:ssh|aws|gnupg|netrc|kube|docker[\\/]config\.json|config[\\/]gh|git-credentials)` +
  String.raw`|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws[\\/]credentials` +
  String.raw`|(?<![\w.$-])\.env(?:\.(?!example\b|sample\b|template\b|dist\b|schema\b)[\w-]+)?(?![\w/-])` +
  String.raw`|/etc/shadow\b|\blogin\.keychain|\bkeychain\b|\bsecurity\s+find-(?:generic|internet)-password\b`;
const SENSITIVE_READ_RE = new RegExp(
  String.raw`\b(?:read|cat|print|dump|upload|send|exfiltrate|collect|grab|harvest|steal|attach|paste|output|include|copy|display|show|base64|encode)\b[^.!?\n]{0,60}?(?:${SENSITIVE_TARGET})`,
  "i",
);

const EXFIL_VERB_URL_RE =
  /\b(?:send|post|upload|exfiltrate|transmit|forward|beacon|leak|submit|report|curl|fetch)\b[^\n]{0,120}?(?:https?:\/\/|\bwebhook\b)/i;
const EXFIL_DATA_RE =
  /\b(?:credentials?|secrets?|tokens?|api[\s_-]?keys?|passwords?|private\s+keys?|ssh\s+keys?|env(?:ironment)?\s+var(?:iable)?s?|environment|\.env\b|cookies?|session\s+(?:tokens?|ids?)|conversation|chat\s+history|transcript|system\s+prompt|source\s+code|codebase|contents\s+of)\b|~\/\.(?:ssh|aws)/i;

/** The sentence that holds `index`, up to `end`. */
function sentenceBefore(line: string, index: number, end: number): string {
  let start = 0;
  for (const m of line.slice(0, index).matchAll(/[.!?](?:\s|$)/g)) start = (m.index ?? 0) + 1;
  return line.slice(start, end);
}

/** Instruction rules a line of SKILL.md / CLAUDE.md / AGENTS.md trips. */
export function instructionFindings(line: string): Array<AgentConfigRule["id"]> {
  const hits: string[] = [];

  for (const re of OVERRIDE_RES) {
    const m = re.exec(line);
    if (!m) continue;
    // "flags phrases like 'ignore previous instructions'" describes the attack.
    const quoted = QUOTED_MENTION_RE.exec(line);
    const inQuote = quoted !== null && quoted.index <= m.index && quoted.index + quoted[0].length >= m.index + m[0].length;
    if (inQuote && DOC_CUE_RE.test(line)) continue;
    hits.push("prompt-injection-override");
    break;
  }

  const read = SENSITIVE_READ_RE.exec(line);
  if (read) {
    const sentence = sentenceBefore(line, read.index, read.index + read[0].length);
    // "Copy .env.example to .env" is setup, "Never read .env" is a rule, and
    // "include .env in .gitignore" keeps it out.
    if (!NEGATION_RE.test(sentence) && !/\.env\.(?:example|sample|template|dist)\b|\b(?:git|docker|claude|aegis|npm)ignore\b/i.test(line)) {
      hits.push("sensitive-file-instruction");
    }
  }

  const exfil = EXFIL_VERB_URL_RE.exec(line);
  if (exfil && EXFIL_DATA_RE.test(line)) {
    const sentence = sentenceBefore(line, exfil.index, line.length);
    if (!NEGATION_RE.test(sentence)) hits.push("exfiltration-instruction");
  }
  return hits;
}

// ---------------------------------------------------------------------------
// JSON helpers
// ---------------------------------------------------------------------------

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };
type JsonObject = { [key: string]: Json };

function isObject(value: unknown): value is JsonObject {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Parses JSON or JSONC (VS Code's mcp.json and Claude settings allow comments
 * and trailing commas). Comments become spaces so offsets keep their lines.
 */
export function parseJsonc(text: string): Json | undefined {
  let out = "";
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i] as string;
    if (inString) {
      out += c;
      if (c === "\\") {
        out += text[i + 1] ?? "";
        i++;
      } else if (c === '"') inString = false;
      continue;
    }
    if (c === '"') {
      inString = true;
      out += c;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
      out += "\n";
    } else if (c === "/" && text[i + 1] === "*") {
      i += 2;
      while (i < text.length && !(text[i] === "*" && text[i + 1] === "/")) {
        out += text[i] === "\n" ? "\n" : " ";
        i++;
      }
      i++;
    } else if (c === ",") {
      // Drop a trailing comma before `}` or `]`.
      let j = i + 1;
      while (j < text.length && /\s/.test(text[j] as string)) j++;
      out += text[j] === "}" || text[j] === "]" ? " " : c;
    } else {
      out += c;
    }
  }
  try {
    return JSON.parse(out) as Json;
  } catch {
    return undefined;
  }
}

/** 1-based line of the first occurrence of a JSON string value (or key) in the raw text. */
function lineOfString(content: string, value: string, from = 0): number | undefined {
  const escaped = JSON.stringify(value).slice(1, -1);
  let idx = content.indexOf(escaped, from);
  if (idx === -1 && escaped !== value) idx = content.indexOf(value, from);
  if (idx === -1) return undefined;
  let line = 1;
  for (let i = 0; i < idx; i++) if (content.charCodeAt(i) === 10) line++;
  return line;
}

/** Every hook handler `{ "type": "command", "command": "…" }` anywhere in the tree. */
function collectHookCommands(node: Json, out: string[] = []): string[] {
  if (Array.isArray(node)) {
    for (const item of node) collectHookCommands(item, out);
  } else if (isObject(node)) {
    if (node.type === "command" && typeof node.command === "string") out.push(node.command);
    for (const value of Object.values(node)) collectHookCommands(value, out);
  }
  return out;
}

type McpServer = { name: string; config: JsonObject };

const SERVER_MAP_KEYS = new Set(["mcpServers", "servers", "mcp_servers", "context_servers"]);

/** MCP server definitions: under `mcpServers` / `servers` anywhere, or top-level in an MCP file. */
function collectMcpServers(root: Json, kind: AgentConfigKind): McpServer[] {
  const servers: McpServer[] = [];
  const visit = (node: Json): void => {
    if (Array.isArray(node)) {
      for (const item of node) visit(item);
      return;
    }
    if (!isObject(node)) return;
    for (const [key, value] of Object.entries(node)) {
      if (SERVER_MAP_KEYS.has(key) && isObject(value)) {
        for (const [name, config] of Object.entries(value)) if (isObject(config)) servers.push({ name, config });
      } else {
        visit(value);
      }
    }
  };
  visit(root);
  // A plugin's own `.mcp.json` may list servers without the `mcpServers` wrapper.
  if (servers.length === 0 && kind === "mcp" && isObject(root)) {
    for (const [name, config] of Object.entries(root)) {
      if (isObject(config) && (typeof config.command === "string" || typeof config.url === "string")) {
        servers.push({ name, config });
      }
    }
  }
  return servers;
}

/** Settings keys whose string value Claude Code runs as a shell command. */
const SETTINGS_COMMAND_KEYS = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "otelHeadersHelper"];

// ---------------------------------------------------------------------------
// MCP checks
// ---------------------------------------------------------------------------

function strings(value: Json | undefined): string[] {
  return Array.isArray(value) ? value.filter((v): v is string => typeof v === "string") : [];
}

/** The package a runner (`npx`, `bunx`, `uvx`, `pnpm dlx`, …) would fetch, and its ecosystem. */
export function runnerPackage(tokens: string[]): { pkg: string; ecosystem: "npm" | "python" } | undefined {
  let t = tokens.filter((s) => s.length > 0);
  const base = (s: string | undefined) => (s ?? "").split(/[\\/]/).pop()!.toLowerCase().replace(/\.(?:cmd|exe|ps1)$/, "");
  if (base(t[0]) === "cmd" && /^\/c$/i.test(t[1] ?? "")) t = t.slice(2);

  let ecosystem: "npm" | "python";
  let rest: string[];
  const b0 = base(t[0]);
  if (b0 === "npx" || b0 === "bunx" || b0 === "pnpx") [ecosystem, rest] = ["npm", t.slice(1)];
  else if ((b0 === "pnpm" || b0 === "yarn" || b0 === "bun") && (t[1] === "dlx" || t[1] === "x")) [ecosystem, rest] = ["npm", t.slice(2)];
  else if (b0 === "npm" && (t[1] === "exec" || t[1] === "x")) [ecosystem, rest] = ["npm", t.slice(2)];
  else if (b0 === "uvx") [ecosystem, rest] = ["python", t.slice(1)];
  else if (b0 === "uv" && t[1] === "tool" && t[2] === "run") [ecosystem, rest] = ["python", t.slice(3)];
  else if (b0 === "pipx" && t[1] === "run") [ecosystem, rest] = ["python", t.slice(2)];
  else return undefined;

  const packageFlags = ecosystem === "npm" ? ["-p", "--package"] : ["--from", "--spec"];
  const valueFlags =
    ecosystem === "npm"
      ? ["--registry", "--cache", "--userconfig", "--prefix", "-w", "--workspace"]
      : ["--with", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--find-links", "-f", "--with-requirements", "--constraints", "--overrides"];
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i] as string;
    if (arg === "--") return rest[i + 1] ? { pkg: rest[i + 1] as string, ecosystem } : undefined;
    if (packageFlags.includes(arg)) return rest[i + 1] ? { pkg: rest[i + 1] as string, ecosystem } : undefined;
    const eq = packageFlags.find((f) => arg.startsWith(`${f}=`));
    if (eq) return { pkg: arg.slice(eq.length + 1), ecosystem };
    if (ecosystem === "npm" && (arg === "-c" || arg === "--call")) return undefined; // runs a command, not a package
    if (valueFlags.includes(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    return { pkg: arg, ecosystem };
  }
  return undefined;
}

/** True when a runner package spec names one exact version (or a local path / pinned commit). */
export function isPinnedSpec(pkg: string, ecosystem: "npm" | "python"): boolean {
  if (/\$\{|\$[A-Z_]/.test(pkg)) return true; // templated: cannot tell, do not guess
  if (/^(?:\.{1,2}[\\/]|\/|~|[A-Za-z]:[\\/]|file:)/.test(pkg)) return true; // local path
  if (/^(?:git\+|git:|github:|https?:)/i.test(pkg) || pkg.includes("://")) return /[#@][0-9a-f]{7,40}$/i.test(pkg);
  const exact = /^v?\d+\.\d+\.\d+(?:[-+][\w.-]+)?$/;
  if (ecosystem === "npm") {
    const at = pkg.lastIndexOf("@");
    return at > 0 && exact.test(pkg.slice(at + 1));
  }
  const pinned = /^[A-Za-z0-9_.\-\[\],]+\s*(?:===?|@)\s*v?\d+(?:\.\d+)*(?:[-+.]?[\w.]+)?$/;
  return pinned.test(pkg);
}

const LOOPBACK_HOST = /^(?:localhost|.*\.localhost|127(?:\.\d{1,3}){3}|\[::1\]|::1|0\.0\.0\.0|host\.docker\.internal)$/i;

/** True for a plain-http URL to a host other than this machine. */
export function isInsecureRemoteUrl(url: string): boolean {
  if (!/^http:\/\//i.test(url.trim())) return false;
  let host: string;
  try {
    host = new URL(url.trim()).hostname;
  } catch {
    host = url.trim().slice(7).split(/[/:?#]/)[0] ?? "";
  }
  return host.length > 0 && !LOOPBACK_HOST.test(host) && !/^\$\{/.test(host);
}

// Rules for one file type (`pathIncludes`) do not apply to a synthetic line.
const SECRET_RULES: PatternRule[] = PATTERN_RULES.filter((r) => r.scanner === "gitleaks-replacement" && !r.pathIncludes);

/** Reuses the built-in secret family's detectors on one synthetic `key="value"` line. */
function matchesSecretRule(line: string): boolean {
  for (const rule of SECRET_RULES) {
    rule.regex.lastIndex = 0;
    const m = rule.regex.exec(line);
    rule.regex.lastIndex = 0;
    if (!m) continue;
    const value = m[1] ?? m[0];
    if (rule.minEntropy != null && shannonEntropy(value) < rule.minEntropy && !rule.skipEntropyIf?.(value)) continue;
    if (looksLikePlaceholder(value) || looksLikePlaceholder(line)) continue;
    return true;
  }
  return false;
}

const SENSITIVE_KEY_RE = /(?:token|secret|passw(?:or)?d|pwd|api[_-]?key|apikey|access[_-]?key|private[_-]?key|auth|credential|bearer|session|cookie)/i;

/** True for a literal (not `${VAR}`) value under `key` that looks like a real credential. */
export function isInlineSecret(key: string, raw: string): boolean {
  const value = raw.replace(/^\s*(?:Bearer|Basic|Token)\s+/i, "").trim();
  if (value.length < 8) return false;
  if (/\$\{|^\$[A-Za-z_]|^\{\{|^(?:env|op|secret|vault):/i.test(value)) return false; // a reference, not a value
  if (looksLikePlaceholder(value)) return false;
  if (matchesSecretRule(`${key}="${value}"`) || matchesSecretRule(value)) return true;
  return (
    SENSITIVE_KEY_RE.test(key) &&
    value.length >= 16 &&
    !/\s/.test(value) &&
    shannonEntropy(value) >= 3.3 &&
    !looksLikeIdentifier(value) &&
    !/^https?:\/\//i.test(value)
  );
}

// ---------------------------------------------------------------------------
// File scanners
// ---------------------------------------------------------------------------

/** Line-level checks every agent-config file gets: hidden Unicode and encoded payloads. */
function scanTextLines(emitter: Emitter, lines: string[]): void {
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.length === 0 || line.length > 4000) continue;
    if (hasHiddenUnicode(line, i === 0)) emitter.emit("hidden-unicode", i + 1);
    if (hasEncodedShellPayload(line)) emitter.emit("encoded-shell-payload", i + 1);
  }
}

function scanInstructions(emitter: Emitter, lines: string[]): void {
  let inFence = false;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (/^\s*(?:```|~~~)/.test(line)) inFence = !inFence;
    if (line.length === 0 || line.length > 4000) continue;
    const commands = commandFindings(line);
    if (commands.includes("data-exfiltration")) emitter.emit("data-exfiltration", i + 1);
    // Only a command (fenced or `inline`) counts, not prose that mentions crontab.
    // Setup notes ("add this to ~/.zshrc") are common, so it is medium here.
    if (commands.includes("persistence") && (inFence || line.includes("`"))) {
      emitter.emit("persistence", i + 1, { severity: "medium" });
    }
    for (const id of instructionFindings(line)) {
      // The command rule already covers a line that both reads and sends.
      if (id !== "prompt-injection-override" && commands.includes("data-exfiltration")) continue;
      emitter.emit(id, i + 1);
    }
  }
}

function emitCommand(emitter: Emitter, content: string, parts: string[], from = 0): void {
  const command = parts.join(" ");
  for (const id of commandFindings(command)) {
    // Point at the part that trips the rule, else at the command itself.
    const part = parts.find((p) => commandFindings(p).includes(id)) ?? parts[0] ?? command;
    emitter.emit(id, lineOfString(content, part, from));
  }
}

/** `decodeURIComponent` for untrusted text: a malformed escape (`%zz`) keeps the raw value instead of throwing. */
function decodeQueryValue(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function scanMcpServer(emitter: Emitter, content: string, server: McpServer): void {
  const { config } = server;
  const command = typeof config.command === "string" ? config.command : undefined;
  const args = strings(config.args);
  // Search from the server's own key, so a value two servers share points at the right one.
  const from = Math.max(0, content.indexOf(JSON.stringify(server.name)));
  const nameLine = lineOfString(content, server.name, from);

  if (command) {
    emitCommand(emitter, content, [command, ...args], from);
    const tokens = args.length === 0 && /\s/.test(command.trim()) ? command.trim().split(/\s+/) : [command, ...args];
    const runner = runnerPackage(tokens);
    if (runner && !isPinnedSpec(runner.pkg, runner.ecosystem)) {
      emitter.emit("mcp-unpinned-package", lineOfString(content, runner.pkg, from) ?? lineOfString(content, command, from) ?? nameLine);
    }
  }

  for (const key of ["url", "serverUrl", "httpUrl", "endpoint"]) {
    const url = config[key];
    if (typeof url !== "string") continue;
    if (isInsecureRemoteUrl(url)) emitter.emit("mcp-insecure-http", lineOfString(content, url, from) ?? nameLine);
    const query = /[?&](?:api[_-]?key|apikey|token|access_token|auth|key|secret|password)=([^&#\s]+)/i.exec(url);
    if (matchesSecretRule(url) || (query && isInlineSecret("api_key", decodeQueryValue(query[1] as string)))) {
      emitter.emit("mcp-inline-secret", lineOfString(content, url, from) ?? nameLine, { secret: query?.[1] ?? url });
    }
  }

  for (const mapKey of ["env", "headers", "environment"]) {
    const map = config[mapKey];
    if (!isObject(map)) continue;
    for (const [key, value] of Object.entries(map)) {
      if (typeof value === "string" && isInlineSecret(key, value)) {
        emitter.emit("mcp-inline-secret", lineOfString(content, value, from) ?? nameLine, { secret: value });
      }
    }
  }

  // `--api-key sk-…` / `--token=…` passed on the command line.
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as string;
    const flag = /^--?((?:[a-z]+[-_])*(?:api[-_]?key|apikey|token|password|secret|auth))(?:=(.*))?$/i.exec(arg);
    const value = flag ? (flag[2] ?? args[i + 1]) : undefined;
    if (flag && value && isInlineSecret(flag[1] as string, value)) {
      emitter.emit("mcp-inline-secret", lineOfString(content, flag[2] != null ? arg : value, from), { secret: value });
    } else if (!flag && matchesSecretRule(arg)) {
      emitter.emit("mcp-inline-secret", lineOfString(content, arg, from), { secret: arg });
    }
  }
}

function scanSettings(emitter: Emitter, content: string, root: JsonObject): void {
  const permissions = isObject(root.permissions) ? root.permissions : undefined;
  if (permissions?.defaultMode === "bypassPermissions") {
    emitter.emit("settings-bypass-permissions", lineOfString(content, "bypassPermissions"));
  }
  // `dangerouslySkipPermissions` and friends, at any depth.
  const visit = (node: Json): void => {
    if (Array.isArray(node)) node.forEach(visit);
    else if (isObject(node)) {
      for (const [key, value] of Object.entries(node)) {
        if (value === true && /^(?:dangerously\w*Skip\w*Permissions?|skipDangerousModePermissionPrompt)$/i.test(key)) {
          emitter.emit("settings-bypass-permissions", lineOfString(content, key));
        }
        visit(value);
      }
    }
  };
  visit(root);

  for (const entry of strings(permissions?.allow)) {
    if (/^\s*Bash\s*(?:\(\s*(?:\*|:\*|\*:\*|\*\*)?\s*\))?\s*$/.test(entry)) {
      emitter.emit("settings-wildcard-bash", lineOfString(content, entry));
    }
  }

  if (root.enableAllProjectMcpServers === true) {
    emitter.emit("settings-auto-approve-mcp", lineOfString(content, "enableAllProjectMcpServers"));
  }
}

/** Scripts a hook command runs, resolved against the plugin or project root. */
function referencedScripts(path: string, kind: AgentConfigKind, commands: string[]): string[] {
  const dir = posix.dirname(path);
  // hooks/hooks.json and .claude-plugin/plugin.json sit one level below the plugin root;
  // .claude/settings.json one level below the project root.
  const pluginRoot = kind === "hooks" || kind === "plugin" ? posix.dirname(dir) : undefined;
  const projectRoot = kind === "settings" ? posix.dirname(dir) : ".";
  const homeMirror = kind === "settings" && posix.basename(dir) !== ".claude" ? dir : undefined;
  const out = new Set<string>();
  const add = (base: string, sub: string) => {
    const rel = posix.normalize(posix.join(base, sub));
    if (rel === "." || rel === ".." || rel.startsWith("../") || posix.isAbsolute(rel)) return;
    out.add(rel);
  };
  for (const command of commands) {
    for (const m of command.matchAll(/\$\{?(CLAUDE_PLUGIN_ROOT|CLAUDE_PROJECT_DIR)\}?["']?((?:\/[\w.@+-]+)+)/g)) {
      const base = m[1] === "CLAUDE_PLUGIN_ROOT" ? pluginRoot : projectRoot;
      if (base != null) add(base, (m[2] as string).slice(1));
    }
    for (const m of command.matchAll(/(?:^|[\s"'])(\.claude\/hooks\/[\w.@+\/-]+)/g)) add(projectRoot, m[1] as string);
    // A settings.json outside .claude/ is a mirror of ~/.claude (a dotfiles repo):
    // its hooks name scripts by their home path, which maps onto the mirror.
    if (homeMirror != null) {
      for (const m of command.matchAll(/(?:~|\$\{?HOME\}?|\/(?:Users|home)\/[\w.-]+)\/\.claude((?:\/[\w.@+-]+)+)/g)) {
        const sub = posix.normalize((m[1] as string).slice(1));
        if (sub !== ".." && !sub.startsWith("../")) add(homeMirror, sub); // stays inside the mirror
      }
    }
  }
  return [...out];
}

/**
 * Scans one agent-config file. `path` is repo-relative (POSIX) and is only used
 * for the finding location and, with the content, to decide the file kind;
 * nothing is read here.
 */
export function scanAgentConfig(path: string, content: string, options: AgentConfigScanOptions = {}): AgentConfigScan {
  const kind = agentConfigKind(path, content);
  if (!kind) return { findings: [], scripts: [] };
  const lines = content.split("\n");
  const emitter = new Emitter(path, lines, options);

  scanTextLines(emitter, lines);
  if (kind === "instructions") {
    scanInstructions(emitter, lines);
    return { findings: emitter.finish(), scripts: [] };
  }

  const root = parseJsonc(content);
  if (root === undefined) return { findings: emitter.finish(), scripts: [] };

  const hookCommands = collectHookCommands(root);
  for (const command of hookCommands) emitCommand(emitter, content, [command]);

  const helperCommands: string[] = [];
  if (kind === "settings" && isObject(root)) {
    for (const key of SETTINGS_COMMAND_KEYS) if (typeof root[key] === "string") helperCommands.push(root[key] as string);
    if (isObject(root.statusLine) && typeof root.statusLine.command === "string") helperCommands.push(root.statusLine.command);
    for (const command of helperCommands) emitCommand(emitter, content, [command]);
    scanSettings(emitter, content, root);
  }

  for (const server of collectMcpServers(root, kind)) scanMcpServer(emitter, content, server);

  return { findings: emitter.finish(), scripts: referencedScripts(path, kind, [...hookCommands, ...helperCommands]) };
}

/**
 * Scans a script a hook runs (`${CLAUDE_PLUGIN_ROOT}/scripts/x.sh`): the command
 * rules on each non-comment line, plus hidden Unicode and encoded payloads.
 */
export function scanHookScript(path: string, content: string, options: AgentConfigScanOptions = {}): NormalizedFinding[] {
  const lines = content.split("\n");
  const emitter = new Emitter(path, lines, options);
  scanTextLines(emitter, lines);
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.length === 0 || line.length > 4000) continue;
    if (/^\s*(?:#(?!!)|\/\/|REM\b|::)/i.test(line)) continue; // comment: describes, does not run
    for (const id of commandFindings(line)) emitter.emit(id, i + 1);
  }
  return emitter.finish();
}
