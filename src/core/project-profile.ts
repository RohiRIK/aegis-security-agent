import { readdir, readFile } from "node:fs/promises";
import { join, posix } from "node:path";

import { looksLikeClaudeSettings } from "./agent-config.ts";
import type { NormalizedFinding } from "./findings.ts";

/**
 * What a repository is and what it ships, read from its own files before any
 * finding is judged. Every statement carries the file and line it rests on;
 * when the files do not say, the profile says nothing rather than guess.
 *
 * Read: the root `package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`,
 * `Dockerfile`, Compose files, `action.yml`, `.claude-plugin/*.json`, and the
 * `run:` / `uses:` steps and `permissions:` blocks of `.github/workflows/*`.
 * A script a workflow step runs (`run: ./scripts/release.sh`) is read too, and
 * counts only if it runs a release command itself; the package.json in the
 * step's `working-directory` names an npm package.
 * Not read: anything else below the root, or outside the repository
 * (registries are never queried). A release step of a kind not listed in
 * RELEASE_COMMANDS / RELEASE_ACTIONS is not reported.
 */

/** A line of a repository file that a profile statement rests on. */
export type ProfileEvidence = { file: string; line?: number; text: string };

/** One statement about the project, with its evidence. */
export type ProfileFact = { label: string; evidence: ProfileEvidence[] };

export type ReleaseKind = "npm" | "container" | "pypi" | "crates" | "github-release";

/** Something a workflow publishes outside the repository. */
export type ReleaseTarget = {
  kind: ReleaseKind;
  /** Package or image name, only when the files name it. */
  name?: string;
  /** Repo-relative path of the workflow that publishes it. */
  workflow: string;
  evidence: ProfileEvidence[];
};

/** A GitHub Actions workflow as far as the profile needs it. */
export type WorkflowProfile = {
  file: string;
  /** Kinds this workflow publishes; empty when it publishes nothing Aegis recognizes. */
  publishes: ReleaseKind[];
  /** `scope: write` grants (`packages`, `contents`, `id-token`, `write-all`). */
  writePermissions: string[];
  /** Every job's token is declared, and none of it is write. */
  readOnly: boolean;
};

export type ProjectProfile = {
  /** What the project is: "Next.js web app", "CLI (`aegis`)", "Container image build". */
  kinds: ProfileFact[];
  /** What it publishes, and where. */
  ships: ReleaseTarget[];
  /** Release channels the files rule out ("npm: package.json is private"). */
  notShipped: ProfileFact[];
  workflows: WorkflowProfile[];
};

export const RELEASE_LABEL: Record<ReleaseKind, string> = {
  npm: "npm package",
  container: "container image",
  pypi: "PyPI package",
  crates: "crates.io crate",
  "github-release": "GitHub release",
};

const MAX_EVIDENCE_TEXT = 120;

/** Trims evidence to one short line and blanks anything shaped like a credential. */
export function evidenceText(text: string): string {
  const one = text.trim().replace(/\s+/g, " ").replace(/(?<!@)\b[A-Za-z0-9+_-]{32,}/g, "[redacted]");
  return one.length > MAX_EVIDENCE_TEXT ? `${one.slice(0, MAX_EVIDENCE_TEXT - 1)}…` : one;
}

function ev(file: string, lines: string[], index: number): ProfileEvidence {
  return { file, line: index + 1, text: evidenceText(lines[index] ?? "") };
}

function findLine(lines: string[], re: RegExp): number {
  return lines.findIndex((l) => re.test(l));
}

async function readText(path: string): Promise<string | undefined> {
  try {
    const text = await readFile(path, "utf8");
    return text.length > 2_000_000 || text.includes("\u0000") ? undefined : text;
  } catch {
    return undefined;
  }
}

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// ---------------------------------------------------------------------------
// Manifests
// ---------------------------------------------------------------------------

/** Dependencies that decide what a Node project is, first match wins. */
const NODE_FRAMEWORKS: [string, string][] = [
  ["next", "Next.js web app"],
  ["nuxt", "Nuxt web app"],
  ["@sveltejs/kit", "SvelteKit web app"],
  ["@remix-run/node", "Remix web app"],
  ["astro", "Astro site"],
  ["@nestjs/core", "NestJS HTTP service"],
  ["express", "Express HTTP service"],
  ["fastify", "Fastify HTTP service"],
  ["hono", "Hono HTTP service"],
  ["koa", "Koa HTTP service"],
];

type PackageJson = { name?: unknown; private?: unknown; bin?: unknown; dependencies?: unknown };

/** Root package.json, or undefined when there is none. */
export type NodeManifest = { name?: string; private: boolean };

function profilePackageJson(text: string, profile: ProjectProfile): NodeManifest | undefined {
  let pkg: PackageJson;
  try {
    const parsed: unknown = JSON.parse(text);
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) return undefined;
    pkg = parsed as PackageJson;
  } catch {
    return undefined;
  }
  const lines = text.split("\n");
  const file = "package.json";
  const name = typeof pkg.name === "string" ? pkg.name : undefined;
  const isPrivate = pkg.private === true;

  const deps = typeof pkg.dependencies === "object" && pkg.dependencies !== null ? (pkg.dependencies as Record<string, unknown>) : {};
  for (const [dep, label] of NODE_FRAMEWORKS) {
    if (!(dep in deps)) continue;
    const i = findLine(lines, new RegExp(`"${escapeRe(dep)}"\\s*:`));
    profile.kinds.push({ label, evidence: i >= 0 ? [ev(file, lines, i)] : [{ file, text: `dependency "${dep}"` }] });
    break;
  }

  if (pkg.bin !== undefined) {
    const names =
      typeof pkg.bin === "string" ? (name ? [name.replace(/^@[^/]+\//, "")] : [])
      : typeof pkg.bin === "object" && pkg.bin !== null ? Object.keys(pkg.bin)
      : [];
    const i = findLine(lines, /"bin"\s*:/);
    profile.kinds.push({
      label: names.length > 0 ? `CLI (${names.map((n) => `\`${n}\``).join(", ")})` : "CLI",
      evidence: i >= 0 ? [ev(file, lines, i)] : [],
    });
  }

  if (isPrivate) {
    const i = findLine(lines, /"private"\s*:\s*true/);
    // Says only what the file proves: the root package is not published. A
    // workspace package below the root can still be (see the Publishes rows).
    profile.notShipped.push({
      label: `npm: the root package${name ? ` "${name}"` : ""} is private, so npm refuses to publish it`,
      evidence: i >= 0 ? [ev(file, lines, i)] : [{ file, text: '"private": true' }],
    });
  }
  return { ...(name ? { name } : {}), private: isPrivate };
}

function profilePyproject(text: string, profile: ProjectProfile): void {
  const lines = text.split("\n");
  const file = "pyproject.toml";
  const scripts = findLine(lines, /^\s*\[(?:project\.scripts|tool\.poetry\.scripts)\]\s*$/);
  if (scripts >= 0) profile.kinds.push({ label: "Python CLI", evidence: [ev(file, lines, scripts)] });
  for (const [dep, label] of [["fastapi", "FastAPI HTTP service"], ["django", "Django web app"], ["flask", "Flask web app"]] as const) {
    const i = findLine(lines, new RegExp(`["'\\s]${dep}\\b`, "i"));
    if (i >= 0) {
      profile.kinds.push({ label, evidence: [ev(file, lines, i)] });
      break;
    }
  }
  if (scripts < 0 && profile.kinds.length === 0) {
    const i = findLine(lines, /^\s*\[(?:project|tool\.poetry)\]\s*$/);
    if (i >= 0) profile.kinds.push({ label: "Python package", evidence: [ev(file, lines, i)] });
  }
}

function profileCargo(text: string, hasMainRs: boolean, profile: ProjectProfile): void {
  const lines = text.split("\n");
  const file = "Cargo.toml";
  const bin = findLine(lines, /^\s*\[\[bin\]\]\s*$/);
  if (bin >= 0) profile.kinds.push({ label: "Rust binary", evidence: [ev(file, lines, bin)] });
  else if (hasMainRs) profile.kinds.push({ label: "Rust binary", evidence: [{ file: "src/main.rs", text: "src/main.rs exists" }] });
  else {
    const pkg = findLine(lines, /^\s*\[(?:package|lib)\]\s*$/);
    if (pkg >= 0) profile.kinds.push({ label: "Rust library", evidence: [ev(file, lines, pkg)] });
  }
}

// ---------------------------------------------------------------------------
// Workflows
// ---------------------------------------------------------------------------

type Step = { start: number; end: number };

function indentOf(line: string): number {
  return line.length - line.trimStart().length;
}

function isBlank(line: string): boolean {
  const t = line.trim();
  return t === "" || t.startsWith("#");
}

/** Line ranges of the list items under each `steps:` key. */
function stepRanges(lines: string[]): Step[] {
  const steps: Step[] = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)steps:\s*$/.exec(lines[i] as string);
    if (!m) continue;
    const base = (m[1] as string).length;
    let current: Step | undefined;
    let itemIndent = -1;
    let j = i + 1;
    for (; j < lines.length; j++) {
      const line = lines[j] as string;
      if (isBlank(line)) continue;
      const ind = indentOf(line);
      if (ind <= base && !line.trimStart().startsWith("-")) break;
      if (ind < base) break;
      if (line.trimStart().startsWith("- ") && (itemIndent < 0 || ind === itemIndent)) {
        itemIndent = ind;
        if (current) steps.push({ ...current, end: j - 1 });
        current = { start: j, end: j };
      }
    }
    if (current) steps.push({ ...current, end: j - 1 });
    i = j - 1;
  }
  return steps;
}

/** `KEY: value` pairs from every `env:` block, for `${{ env.KEY }}`. */
function envValues(lines: string[]): Record<string, string> {
  const env: Record<string, string> = {};
  for (const line of lines) {
    const m = /^\s*([A-Z][A-Z0-9_]*)\s*:\s*["']?([^"'#\s][^"'#]*?)["']?\s*(?:#.*)?$/.exec(line);
    if (m && !(m[1] as string in env)) env[m[1] as string] = (m[2] as string).trim();
  }
  return env;
}

function resolveEnv(value: string, env: Record<string, string>): string | undefined {
  const out = value.replace(/\$\{\{\s*env\.([A-Za-z_][A-Za-z0-9_]*)\s*\}\}/g, (_, k: string) => env[k] ?? "\u0000");
  return out.includes("\u0000") || out.includes("${{") ? undefined : out;
}

const RELEASE_ACTIONS: [RegExp, ReleaseKind][] = [
  [/^JS-DevTools\/npm-publish@/i, "npm"],
  [/^pypa\/gh-action-pypi-publish@/i, "pypi"],
  [/^softprops\/action-gh-release@/i, "github-release"],
  [/^ncipollo\/release-action@/i, "github-release"],
  [/^actions\/create-release@/i, "github-release"],
  [/^googleapis\/release-please-action@/i, "github-release"],
  [/^google-github-actions\/release-please-action@/i, "github-release"],
];

const RELEASE_COMMANDS: [RegExp, ReleaseKind][] = [
  [/\b(?:npm|pnpm|bun)(?:\s+-[\w-]+)*\s+publish\b|\byarn\s+(?:npm\s+)?publish\b|\bchangeset\s+publish\b/, "npm"],
  [/\btwine\s+upload\b|\buv\s+publish\b|\bpoetry\s+publish\b|\bhatch\s+publish\b|\bflit\s+publish\b/, "pypi"],
  [/\bcargo\s+publish\b/, "crates"],
  [/\bgh\s+release\s+create\b/, "github-release"],
  [/\bdocker\s+push\b|\bdocker\s+buildx\s+build\b[^\n]*--push\b|\bpodman\s+push\b/, "container"],
];

function yamlValue(line: string, key: string): string | undefined {
  const m = new RegExp(`^\\s*-?\\s*${key}\\s*:\\s*(.*?)\\s*(?:#.*)?$`).exec(line);
  if (!m) return undefined;
  return (m[1] as string).replace(/^["']|["']$/g, "");
}

/** The image a container step pushes, resolved through env, when the workflow names one. */
function containerImage(lines: string[], steps: Step[], env: Record<string, string>): string | undefined {
  for (const step of steps) {
    for (let i = step.start; i <= step.end; i++) {
      const line = lines[i] as string;
      const images = yamlValue(line, "images");
      if (images !== undefined) {
        const first = images === "|" || images === ">" || images === "" ? (lines[i + 1] ?? "").trim() : images;
        const resolved = resolveEnv(first.split(",")[0]!.trim(), env);
        if (resolved) return resolved;
      }
    }
  }
  return undefined;
}

/** Permission grants and read-only status, from every `permissions:` block. */
function permissionsOf(lines: string[]): { write: string[]; readOnly: boolean } {
  const write = new Set<string>();
  let topLevel = false;
  const declaredJobs = new Set<number>();
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    const m = /^(\s*)permissions\s*:\s*(.*?)\s*(?:#.*)?$/.exec(line);
    if (!m) continue;
    const ind = (m[1] as string).length;
    if (ind === 0) topLevel = true;
    else declaredJobs.add(ind);
    const inline = m[2] as string;
    if (inline === "write-all") write.add("write-all");
    if (inline !== "") continue;
    for (let j = i + 1; j < lines.length; j++) {
      const l = lines[j] as string;
      if (isBlank(l)) continue;
      if (indentOf(l) <= ind) break;
      const g = /^\s*([\w-]+)\s*:\s*write\b/.exec(l);
      if (g) write.add(g[1] as string);
    }
  }
  // Without a top-level block, every job must declare its own.
  let jobsDeclared = topLevel;
  if (!topLevel) {
    const jobsAt = lines.findIndex((l) => /^jobs\s*:\s*$/.test(l));
    if (jobsAt >= 0) {
      const jobIndent = lines.slice(jobsAt + 1).find((l) => !isBlank(l));
      const ji = jobIndent ? indentOf(jobIndent) : 2;
      let jobs = 0;
      let declared = 0;
      for (let i = jobsAt + 1; i < lines.length; i++) {
        const l = lines[i] as string;
        if (isBlank(l)) continue;
        if (indentOf(l) === 0) break;
        if (indentOf(l) === ji && /^\s*[\w-]+\s*:\s*$/.test(l)) {
          jobs++;
          for (let k = i + 1; k < lines.length; k++) {
            const lk = lines[k] as string;
            if (isBlank(lk)) continue;
            if (indentOf(lk) <= ji) break;
            if (indentOf(lk) === ji + 2 && /^\s*permissions\s*:/.test(lk)) declared++;
          }
        }
      }
      jobsDeclared = jobs > 0 && jobs === declared;
    }
  }
  return { write: [...write].sort(), readOnly: jobsDeclared && write.size === 0 };
}

/** Reads repo files for the profile; caches each path, refuses paths outside the repo. */
type RepoReader = (rel: string) => Promise<string | undefined>;

function makeReader(dir: string): RepoReader {
  const cache = new Map<string, Promise<string | undefined>>();
  return (rel) => {
    const norm = posix.normalize(rel);
    if (norm === ".." || norm.startsWith("../") || posix.isAbsolute(norm)) return Promise.resolve(undefined);
    let hit = cache.get(norm);
    if (!hit) {
      hit = readText(join(dir, norm));
      cache.set(norm, hit);
    }
    return hit;
  };
}

/** The first line of a script that runs a release command, skipping comments and echo. */
function releaseLineIn(text: string): { index: number; kind: ReleaseKind } | undefined {
  const lines = text.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (/^\s*(?:#|\/\/)/.test(line) || /^\s*(?:echo|printf)\b/.test(line)) continue;
    for (const [re, kind] of RELEASE_COMMANDS) if (re.test(line)) return { index: i, kind };
  }
  return undefined;
}

/** Name of the npm package at `pkgDir`, when its package.json names one and is not private. */
async function npmPackageAt(read: RepoReader, pkgDir: string): Promise<{ name: string; evidence: ProfileEvidence } | undefined> {
  const rel = posix.join(pkgDir, "package.json");
  const text = await read(rel);
  if (!text) return undefined;
  try {
    const pkg = JSON.parse(text) as PackageJson;
    if (typeof pkg.name !== "string" || pkg.private === true) return undefined;
    const lines = text.split("\n");
    const i = findLine(lines, /"name"\s*:/);
    return { name: pkg.name, evidence: i >= 0 ? ev(rel, lines, i) : { file: rel, text: `"name": "${pkg.name}"` } };
  } catch {
    return undefined;
  }
}

const SCRIPT_REF = /(?:^|[\s;&|(])((?:\.{1,2}\/|[\w-]+\/)[\w./-]*\.(?:sh|bash|mjs|cjs|js|ts|py))(?=$|[\s;&|)])/g;

async function profileWorkflow(file: string, text: string, read: RepoReader, profile: ProjectProfile): Promise<void> {
  const lines = text.split("\n");
  const steps = stepRanges(lines);
  const env = envValues(lines);
  const found = new Map<string, ReleaseTarget>();
  const add = (kind: ReleaseKind, evidence: ProfileEvidence[], name?: string) => {
    const key = `${kind}:${name ?? ""}`;
    const existing = found.get(key);
    if (existing) existing.evidence.push(...evidence);
    else found.set(key, { kind, ...(name ? { name } : {}), workflow: file, evidence });
  };

  for (const step of steps) {
    let uses: string | undefined;
    let usesAt = -1;
    let push = -1;
    let workingDir = ".";
    for (let i = step.start; i <= step.end; i++) {
      const wd = yamlValue(lines[i] as string, "working-directory");
      if (wd !== undefined && !wd.includes("${{")) workingDir = posix.normalize(wd.replace(/^\.\//, "")) || ".";
    }
    const npmName = async () => {
      const pkg = await npmPackageAt(read, workingDir);
      return pkg ? { name: pkg.name, evidence: [pkg.evidence] } : { name: undefined, evidence: [] };
    };

    let inRun = false;
    for (let i = step.start; i <= step.end; i++) {
      const line = lines[i] as string;
      const u = yamlValue(line, "uses");
      if (u !== undefined) {
        uses = u;
        usesAt = i;
      }
      const p = yamlValue(line, "push");
      if (p !== undefined && p !== "false") push = i;
      const r = yamlValue(line, "run");
      if (r !== undefined) inRun = true;
      if (!inRun || line.trimStart().startsWith("#")) continue;
      const body = r ?? line;
      if (/^\s*(?:echo|printf)\b/.test(body)) continue; // prints the words, runs nothing

      for (const [re, kind] of RELEASE_COMMANDS) {
        if (!re.test(body)) continue;
        const pkg = kind === "npm" ? await npmName() : { name: undefined, evidence: [] };
        add(kind, [ev(file, lines, i), ...pkg.evidence], pkg.name);
      }
      // A script the step runs: read it, and count it only if it runs a release command itself.
      for (const m of body.matchAll(SCRIPT_REF)) {
        const rel = posix.normalize(posix.join(workingDir, m[1] as string));
        const script = await read(rel);
        const hit = script ? releaseLineIn(script) : undefined;
        if (!script || !hit) continue;
        const scriptLines = script.split("\n");
        const pkg = hit.kind === "npm" ? await npmName() : { name: undefined, evidence: [] };
        add(hit.kind, [ev(file, lines, i), ev(rel, scriptLines, hit.index), ...pkg.evidence], pkg.name);
      }
    }
    if (uses !== undefined) {
      if (/^docker\/build-push-action@/i.test(uses) && push >= 0) {
        add("container", [ev(file, lines, usesAt), ev(file, lines, push)], containerImage(lines, steps, env));
      }
      for (const [re, kind] of RELEASE_ACTIONS) if (re.test(uses)) add(kind, [ev(file, lines, usesAt)]);
    }
  }

  const perms = permissionsOf(lines);
  const kinds = [...new Set([...found.values()].map((t) => t.kind))];
  profile.workflows.push({ file, publishes: kinds, writePermissions: perms.write, readOnly: perms.readOnly });
  profile.ships.push(...found.values());
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

/** Reads the repository root at `dir` and returns its profile. Never throws. */
export async function detectProjectProfile(dir: string): Promise<ProjectProfile> {
  const profile: ProjectProfile = { kinds: [], ships: [], notShipped: [], workflows: [] };
  let rootEntries: string[] = [];
  try {
    rootEntries = await readdir(dir);
  } catch {
    return profile;
  }
  const has = (name: string) => rootEntries.includes(name);

  const read = makeReader(dir);
  if (has("package.json")) {
    const text = await read("package.json");
    if (text) profilePackageJson(text, profile);
  }
  if (has("pyproject.toml")) {
    const text = await readText(join(dir, "pyproject.toml"));
    if (text) profilePyproject(text, profile);
  }
  if (has("Cargo.toml")) {
    const text = await readText(join(dir, "Cargo.toml"));
    const mainRs = (await readText(join(dir, "src", "main.rs"))) !== undefined;
    if (text) profileCargo(text, mainRs, profile);
  }
  if (has("go.mod")) {
    const text = await readText(join(dir, "go.mod"));
    const lines = text?.split("\n") ?? [];
    const i = findLine(lines, /^module\s+\S+/);
    const label = has("main.go") ? "Go binary" : "Go module";
    if (i >= 0) profile.kinds.push({ label, evidence: [ev("go.mod", lines, i)] });
  }
  if (has("Dockerfile")) {
    const text = await readText(join(dir, "Dockerfile"));
    const lines = text?.split("\n") ?? [];
    const i = findLine(lines, /^\s*FROM\s+/i);
    profile.kinds.push({ label: "Container image build (Dockerfile)", evidence: [i >= 0 ? ev("Dockerfile", lines, i) : { file: "Dockerfile", text: "Dockerfile exists" }] });
  }
  for (const compose of ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"]) {
    if (!has(compose)) continue;
    profile.kinds.push({ label: "Docker Compose stack", evidence: [{ file: compose, text: `${compose} exists` }] });
    break;
  }
  for (const action of ["action.yml", "action.yaml"]) {
    if (!has(action)) continue;
    const text = await readText(join(dir, action));
    const lines = text?.split("\n") ?? [];
    const i = findLine(lines, /^\s*runs\s*:/);
    profile.kinds.push({ label: "GitHub Action", evidence: [i >= 0 ? ev(action, lines, i) : { file: action, text: `${action} exists` }] });
    break;
  }
  for (const settings of ["settings.json", "settings.local.json"]) {
    if (!has(settings)) continue;
    const text = await read(settings);
    if (!text || !looksLikeClaudeSettings(text)) continue;
    const lines = text.split("\n");
    const i = findLine(lines, /claude-code-settings|"(?:permissions|hooks|skipDangerousModePermissionPrompt|enabledPlugins)"\s*:/);
    profile.kinds.push({
      label: "Claude Code settings (a copy of ~/.claude)",
      evidence: [i >= 0 ? ev(settings, lines, i) : { file: settings, text: "Claude Code settings keys" }],
    });
    break;
  }
  if (has(".claude-plugin")) {
    for (const [file, label] of [["plugin.json", "Claude Code plugin"], ["marketplace.json", "Claude Code plugin marketplace"]] as const) {
      const rel = posix.join(".claude-plugin", file);
      if ((await readText(join(dir, rel))) !== undefined) profile.kinds.push({ label, evidence: [{ file: rel, text: `${rel} exists` }] });
    }
  }

  let workflows: string[] = [];
  try {
    workflows = (await readdir(join(dir, ".github", "workflows"))).filter((f) => /\.ya?ml$/i.test(f)).sort();
  } catch {
    workflows = [];
  }
  for (const wf of workflows) {
    const rel = posix.join(".github", "workflows", wf);
    const text = await readText(join(dir, rel));
    if (text) await profileWorkflow(rel, text, read, profile);
  }

  return profile;
}

// ---------------------------------------------------------------------------
// Applying the profile to findings
// ---------------------------------------------------------------------------

/** "container image ghcr.io/x/y" / "GitHub release". */
export function releaseText(target: ReleaseTarget): string {
  return target.name ? `${RELEASE_LABEL[target.kind]} ${target.name}` : RELEASE_LABEL[target.kind];
}

const WORKFLOW_FILE = /^\.github\/workflows\/[^/]+\.ya?ml$/i;

/**
 * Ties a GitHub Actions finding to what its workflow does. In a workflow that
 * publishes, the note names what it publishes (the severity stands). In one
 * whose every job declares a read-only token and that publishes nothing, an
 * unpinned action can change what the job runs but not what the project ships,
 * so `unpinned-uses` drops from high to medium. Anything else is unchanged.
 */
export function applyProjectProfile(finding: NormalizedFinding, profile: ProjectProfile): NormalizedFinding {
  const file = finding.location?.file;
  if (!file || finding.scanner !== "zizmor" || !WORKFLOW_FILE.test(file)) return finding;
  const wf = profile.workflows.find((w) => w.file === file);
  if (!wf) return finding;
  const targets = profile.ships.filter((s) => s.workflow === file);
  if (targets.length > 0) {
    return { ...finding, projectNote: `this workflow publishes the ${targets.map(releaseText).join(" and ")}` };
  }
  if (wf.readOnly && finding.ruleId === "zizmor/unpinned-uses" && finding.severity === "high") {
    return {
      ...finding,
      severity: "medium",
      originalSeverity: finding.originalSeverity ?? "high",
      projectNote: "read-only workflow that publishes nothing; was high",
    };
  }
  return finding;
}
