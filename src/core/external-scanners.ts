import crypto from "node:crypto";
import { existsSync } from "node:fs";
import { join } from "node:path";

import { toRelativePath } from "./dedupe.ts";
import type { Severity, NormalizedFinding } from "./findings.ts";

/**
 * Adapters for third-party scanners whose output is not parsed in
 * `security.ts`: the optional Gitleaks and njsscan (not shipped with Aegis; when
 * one is absent the scan records it as `skipped` rather than `degraded`), and
 * zizmor (provisioned by `aegis tools install`).
 */

function fingerprint(parts: string[]): string {
  return crypto.createHash("sha256").update(parts.join(":")).digest("hex").slice(0, 12);
}

// ---------------------------------------------------------------------------
// gitleaks
// ---------------------------------------------------------------------------

type GitleaksResult = {
  RuleID?: string;
  Description?: string;
  File?: string;
  StartLine?: number;
  EndLine?: number;
  Entropy?: number;
  /** Plaintext credential. Read only to hash it in memory; never copied into a finding. */
  Secret?: string;
  // `Match` is deliberately absent from this type: it embeds the plaintext credential.
};

/** Gitleaks rule ids whose hits are live credentials rather than shape guesses. */
const GITLEAKS_CRITICAL = /(?:private-key|aws-secret|gcp-|slack-|stripe|github-pat|gitlab-pat|npm-|openai|anthropic)/i;

/**
 * Parses `gitleaks ... --report-format json` output.
 * NEVER copies the `Secret`/`Match` fields — only rule identity and location.
 */
export function gitleaksToNormalized(stdout: string, root?: string): NormalizedFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];

  const findings: NormalizedFinding[] = [];
  for (const raw of parsed as GitleaksResult[]) {
    if (!raw || typeof raw !== "object") continue;
    const rule = typeof raw.RuleID === "string" && raw.RuleID.length > 0 ? raw.RuleID : "unknown";
    const file = typeof raw.File === "string" ? (root ? toRelativePath(raw.File, root) : raw.File) : "";
    const line = typeof raw.StartLine === "number" ? raw.StartLine : undefined;
    const ruleId = `gitleaks/${rule}`;
    const severity: Severity = GITLEAKS_CRITICAL.test(rule) ? "critical" : "high";

    findings.push({
      scanner: "gitleaks",
      ruleId,
      // Description is the rule's own text, never the matched value.
      message: typeof raw.Description === "string" && raw.Description.length > 0
        ? raw.Description
        : `Secret pattern matched: ${rule}`,
      severity,
      ...(file ? { location: { file, ...(line != null ? { startLine: line } : {}) } } : {}),
      fingerprint: fingerprint(["gitleaks", ruleId, file, String(line ?? 0)]),
      cwe: ["CWE-798"],
      ...(typeof raw.Secret === "string" && raw.Secret.length > 0
        ? { secretHash: crypto.createHash("sha256").update(raw.Secret).digest("hex") }
        : {}),
      fix: "Rotate the exposed credential, then purge it from git history (git filter-repo) — deleting the line is not enough.",
    });
  }
  return findings;
}

// ---------------------------------------------------------------------------
// njsscan
// ---------------------------------------------------------------------------

type NjsscanFile = {
  file_path?: string;
  match_lines?: unknown;
};

type NjsscanRule = {
  files?: NjsscanFile[];
  metadata?: {
    severity?: string;
    description?: string;
    cwe?: string;
    owasp?: string;
  };
};

function mapNjsscanSeverity(severity: string | undefined): Severity {
  switch ((severity ?? "").toUpperCase()) {
    case "ERROR":
      return "high";
    case "WARNING":
      return "medium";
    case "INFO":
      return "low";
    default:
      return "medium";
  }
}

function firstMatchLine(value: unknown): number | undefined {
  if (!Array.isArray(value)) return undefined;
  const first = value[0];
  return typeof first === "number" ? first : undefined;
}

/**
 * Parses `njsscan --json` output. njsscan groups by rule id under a
 * `nodejs`/`templates` section, each holding the files it fired on.
 */
export function njsscanToNormalized(stdout: string, root?: string): NormalizedFinding[] {
  let parsed: Record<string, unknown>;
  try {
    const raw: unknown = JSON.parse(stdout);
    // `JSON.parse("null")` yields null, which is typeof "object" — guard both.
    if (raw === null || typeof raw !== "object" || Array.isArray(raw)) return [];
    parsed = raw as Record<string, unknown>;
  } catch {
    return [];
  }

  const findings: NormalizedFinding[] = [];
  for (const section of ["nodejs", "templates"]) {
    const rules = parsed[section];
    if (!rules || typeof rules !== "object") continue;

    for (const [rule, body] of Object.entries(rules as Record<string, NjsscanRule>)) {
      if (!body || typeof body !== "object") continue;
      const severity = mapNjsscanSeverity(body.metadata?.severity);
      const description = body.metadata?.description ?? rule;
      const ruleId = `njsscan/${rule}`;

      for (const file of body.files ?? []) {
        const path = typeof file?.file_path === "string" ? (root ? toRelativePath(file.file_path, root) : file.file_path) : "";
        const line = firstMatchLine(file?.match_lines);
        findings.push({
          scanner: "njsscan",
          ruleId,
          message: description,
          severity,
          ...(path ? { location: { file: path, ...(line != null ? { startLine: line } : {}) } } : {}),
          fingerprint: fingerprint(["njsscan", ruleId, path, String(line ?? 0)]),
          ...(body.metadata?.cwe && /CWE-\d+/i.test(body.metadata.cwe)
            ? { cwe: [...new Set([...body.metadata.cwe.matchAll(/CWE-(\d+)/gi)].map((m) => `CWE-${m[1]}`))] }
            : {}),
          fix: body.metadata?.cwe
            ? `Review against ${body.metadata.cwe}${body.metadata.owasp ? ` / ${body.metadata.owasp}` : ""} and apply the framework-recommended mitigation.`
            : "Apply the framework-recommended mitigation for this rule.",
        });
      }
    }
  }
  return findings;
}

// ---------------------------------------------------------------------------
// zizmor
// ---------------------------------------------------------------------------

type ZizmorPoint = { row?: number; column?: number };

type ZizmorLocation = {
  symbolic?: {
    key?: { Local?: { verbatim_path?: string } };
    annotation?: string;
    kind?: string;
  };
  concrete?: {
    location?: { start_point?: ZizmorPoint; end_point?: ZizmorPoint };
    // `feature` (the quoted workflow text) is deliberately absent: it can hold
    // a hard-coded credential and is never copied into a finding.
  };
};

type ZizmorFinding = {
  ident?: string;
  desc?: string;
  url?: string;
  determinations?: { confidence?: string; severity?: string };
  locations?: ZizmorLocation[];
  ignored?: boolean;
  fixes?: { title?: string }[];
};

/**
 * CWE ids for zizmor audits where one clearly applies. Audits not listed carry
 * no CWE (the built-in mapping table is a later slice); they still de-duplicate
 * against other tools by rule id.
 */
export const ZIZMOR_CWE: Record<string, string[]> = {
  "template-injection": ["CWE-94"],
  "hardcoded-container-credentials": ["CWE-798"],
  "unpinned-uses": ["CWE-829"],
  "unpinned-images": ["CWE-829"],
  "excessive-permissions": ["CWE-250"],
  "artipacked": ["CWE-522"],
};

function mapZizmorSeverity(severity: string | undefined): Severity {
  switch ((severity ?? "").toLowerCase()) {
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
      return "low";
    case "informational":
      return "info";
    default:
      return "low";
  }
}

function primaryLocation(locations: ZizmorLocation[] | undefined): ZizmorLocation | undefined {
  if (!Array.isArray(locations)) return undefined;
  return locations.find((l) => l?.symbolic?.kind === "Primary") ?? locations[0];
}

/**
 * Parses `zizmor --format json-v1` output into findings. zizmor rows are
 * 0-based; Aegis lines are 1-based. Findings zizmor marks `ignored` are
 * dropped (only possible for a trusted target, since untrusted targets run
 * with `--no-ignores`).
 */
export function zizmorToNormalized(stdout: string, root?: string): NormalizedFinding[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return [];
  }
  if (!Array.isArray(parsed)) return [];

  const findings: NormalizedFinding[] = [];
  for (const raw of parsed as ZizmorFinding[]) {
    if (!raw || typeof raw !== "object" || raw.ignored === true) continue;
    const ident = typeof raw.ident === "string" && raw.ident.length > 0 ? raw.ident : "unknown";
    const ruleId = `zizmor/${ident}`;
    const loc = primaryLocation(raw.locations);
    const given = loc?.symbolic?.key?.Local?.verbatim_path;
    const file = typeof given === "string" ? (root ? toRelativePath(given, root) : given) : "";
    const start = loc?.concrete?.location?.start_point;
    const end = loc?.concrete?.location?.end_point;
    const startLine = typeof start?.row === "number" ? start.row + 1 : undefined;
    // An end point at column 0 sits at the start of the next line, which the span does not include.
    const endLine = typeof end?.row === "number" ? (end.column === 0 ? end.row : end.row + 1) : undefined;
    const column = typeof start?.column === "number" ? start.column : 0;

    const desc = typeof raw.desc === "string" && raw.desc.length > 0 ? raw.desc : `zizmor audit: ${ident}`;
    const annotation = typeof loc?.symbolic?.annotation === "string" ? loc.symbolic.annotation : "";
    const confidence = (raw.determinations?.confidence ?? "").toLowerCase();
    const message = [desc, annotation ? `: ${annotation}` : "", confidence ? ` (confidence: ${confidence})` : ""].join("");

    const url = typeof raw.url === "string" && /^https:\/\//.test(raw.url) ? raw.url : undefined;
    const fixTitle = raw.fixes?.find((f) => typeof f?.title === "string" && f.title.length > 0)?.title;
    const fix = [
      fixTitle ? `${fixTitle.charAt(0).toUpperCase()}${fixTitle.slice(1)}.` : "",
      url ? `See ${url}` : "",
    ].filter(Boolean).join(" ");

    findings.push({
      scanner: "zizmor",
      ruleId,
      message,
      severity: mapZizmorSeverity(raw.determinations?.severity),
      ...(file
        ? {
            location: {
              file,
              ...(startLine != null ? { startLine } : {}),
              ...(endLine != null && startLine != null && endLine > startLine ? { endLine } : {}),
            },
          }
        : {}),
      fingerprint: fingerprint(["zizmor", ruleId, file, String(startLine ?? 0), String(column)]),
      ...(ZIZMOR_CWE[ident] ? { cwe: ZIZMOR_CWE[ident] } : {}),
      ...(fix ? { fix } : {}),
      // zizmor rates its own confidence; Aegis keeps it (see core/confidence.ts).
      ...(confidence === "high" || confidence === "medium" || confidence === "low" ? { confidence } : {}),
    });
  }
  return findings;
}

/**
 * zizmor exits 3 with "no inputs collected" when the target holds no workflow,
 * action or Dependabot file it can parse. That is a clean result for most
 * repos, not a crash.
 */
export function zizmorFoundNoInputs(exitCode: number, stderr: string): boolean {
  return exitCode === 3 && /no inputs collected/i.test(stderr);
}

/**
 * zizmor skips a workflow it cannot parse with only a WARN log line, so a
 * broken file would otherwise look like a clean one. Counted per occurrence.
 */
export function zizmorWarnings(stderr: string): string | undefined {
  const unparsed = (stderr.match(/failed to parse input/gi) ?? []).length;
  if (unparsed === 0) return undefined;
  return `${unparsed} workflow/action file(s) could not be parsed and were not audited (run zizmor directly to see which)`;
}

// ---------------------------------------------------------------------------
// Argv
// ---------------------------------------------------------------------------

/**
 * gitleaks argv for a directory scan. `--exit-code 0` keeps a findings result
 * from looking like a tool failure; the exit code comes from Aegis, not gitleaks.
 * For an untrusted target, pass `ownConfig` (a file holding
 * {@link GITLEAKS_DEFAULT_CONFIG}): it replaces the target's `.gitleaks.toml`,
 * and `gitleaks:allow` comments are not honoured. Gitleaks still reads a
 * `.gitleaksignore` in the target; see {@link gitleaksIgnoreWarning}.
 */
export function gitleaksArgv(dir: string, ownConfig?: string): string[] {
  return [
    "gitleaks",
    "dir",
    dir,
    "--report-format", "json",
    "--report-path", "/dev/stdout",
    "--no-banner",
    "--exit-code", "0",
    ...(ownConfig ? ["--config", ownConfig, "--ignore-gitleaks-allow", "--gitleaks-ignore-path", "/dev/null"] : []),
  ];
}

/** Gitleaks' built-in rules and nothing else. */
export const GITLEAKS_DEFAULT_CONFIG = "[extend]\nuseDefault = true\n";

/**
 * Gitleaks has no switch for a `.gitleaksignore` in the target's root. An entry
 * only matches when it names the absolute path of the file, so it rarely works,
 * but an untrusted target that carries one must not look like a clean run.
 */
export function gitleaksIgnoreWarning(dir: string): string | undefined {
  return existsSync(join(dir, ".gitleaksignore"))
    ? "the target has a .gitleaksignore, which gitleaks cannot be told to skip: it may hide findings"
    : undefined;
}

export function njsscanArgv(dir: string): string[] {
  return ["njsscan", "--json", dir];
}
