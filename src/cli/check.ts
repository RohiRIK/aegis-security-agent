import { prepareStagedTrivy } from "../core/staged-npm-trivy.ts";
import { loadBuiltinNpmCache, matchStagedNpm, stagedManifestAgrees } from "../core/staged-npm-builtin.ts";
import { describeStagedNpmLock, isNpmLockPath, sha256, type NpmLockInput } from "../core/staged-npm-evidence.ts";
import { getStagedPackCoverage, isStagedPack, missingRequiredPacks, type PackCoverage, type StagedPack } from "../core/staged-coverage.ts";
import { gitArgv, safeGitEnv } from "../lib/git.ts";
import { spawnTracked } from "../lib/scanner.ts";
import { scanPath, scanContent, scanAgentConfigFile, type CappedMatches } from "../core/builtin-scan.ts";
import { applyPathContext } from "../core/path-context.ts";
import type { NormalizedFinding } from "../core/findings.ts";

export const CHECK_HELP = `Usage: aegis check --staged [--json] [--require-pack <id>] [--npm-engine builtin|trivy]

Experimental: it misses some secrets and can block commits that are fine.

Check staged Git blobs with Aegis's built-in rules. No working-tree reads,
external tool downloads, hooks installed, or code changes. Select the built-in
offline npm matcher with --npm-engine builtin --npm-cache <absolute-dir>
--npm-manifest-sha256 <digest>, or use an installed Trivy with --npm-engine
trivy --npm-cache <absolute-dir> --npm-trivy <absolute-executable>.
Without an engine, npm is not run. Neither engine updates its cache.

Exit: 0 passed · 1 blocked on high/critical · 2 usage · 3 incomplete coverage`;

const MAX_FILES = 128;
const MAX_BLOB = 2 * 1024 * 1024;
const MAX_TOTAL = 16 * 1024 * 1024;
const MAX_LINE = 2000;
const SCAN_OPTIONS = { useInlineIgnores: false };
const UTF8 = new TextDecoder("utf-8", { fatal: true });

type NpmOptions = { directory: string } & ({id: "builtin"; pin: string} | {id: "trivy"; binary: string});
type Gap = { path?: string; reason: string };
type Entry = { path: string; oid: string };
type CheckFinding = { path: string; line?: number; rule: string; severity: NormalizedFinding["severity"]; message: string };
type CheckResult = {
  schema: "aegis/staged-check-v1";
  profile: "builtin-text";
  status: "passed" | "blocked" | "incomplete";
  scanned: number;
  binaryExcluded: number;
  gaps: Gap[];
  packs: PackCoverage[];
  npmEngine?: { id: NpmOptions["id"]; manifestSha256?: string };
  npmInputEvidence?: { stagedDiffSha256: string; locks: NpmLockInput[] };
  findings: CheckFinding[];
  /** Medium or lower matches past the per-file cap; they cannot block, so they are only counted. */
  omitted?: number;
};

async function git(cwd: string, args: string[], maxBytes: number): Promise<Uint8Array> {
  const child = spawnTracked(gitArgv(...args), {
    cwd,
    env: safeGitEnv({ GIT_NO_LAZY_FETCH: "1", GIT_NO_REPLACE_OBJECTS: "1", GIT_CONFIG_COUNT: "0",
      GIT_CONFIG_PARAMETERS: undefined, GIT_CONFIG_GLOBAL: "/dev/null", GIT_OPTIONAL_LOCKS: "0" }),
  });
  const read = async () => {
    const stream = child.stdout.getReader();
    const parts: Uint8Array[] = [];
    let len = 0;
    try {
      for (;;) {
        const { done, value } = await stream.read();
        if (done) break;
        len += value.byteLength;
        if (len > maxBytes) {
          child.kill();
          await stream.cancel();
          throw new Error("Git output exceeded the scan limit");
        }
        parts.push(value);
      }
    } finally {
      stream.releaseLock();
    }
    return Buffer.concat(parts, len);
  };
  const deadline = setTimeout(() => child.kill("SIGKILL"), 3000);
  try {
    const [status, stdout] = await Promise.all([child.exited, read(), new Response(child.stderr).arrayBuffer()]);
    if (status !== 0) throw new Error("Git could not read the staged content");
    return stdout;
  } finally {
    clearTimeout(deadline);
  }
}

function entries(raw: string): { files: Entry[]; gaps: Gap[]; paths: string[] } {
  const files: Entry[] = [];
  const gaps: Gap[] = [];
  const paths: string[] = [];
  if (raw === "") return { files, gaps, paths };
  const records = raw.split("\0");
  if (records.pop() !== "" || records.length % 2) throw new Error("Unexpected staged index format");
  for (let i = 0; i < records.length; i += 2) {
    const meta = /^:[0-7]{6} ([0-7]{6}) [0-9a-f]{40,64} ([0-9a-f]{40,64}) ([ADMTUXB])$/.exec(records[i]!);
    const path = records[i + 1]!;
    if (!meta || !path) throw new Error("Unexpected staged index entry");
    paths.push(path);
    if (meta[3] === "D") continue;
    if (!/^(A|M|T)$/.test(meta[3]!) || !/^100(644|755)$/.test(meta[1]!) || /^0+$/.test(meta[2]!)) {
      gaps.push({ path, reason: "unsupported or unmerged index entry" });
      continue;
    }
    files.push({ path, oid: meta[2]! });
  }
  return { files, gaps, paths };
}

function blocks(severity: NormalizedFinding["severity"]): boolean {
  return severity === "critical" || severity === "high";
}

export async function stagedCheck(cwd: string, required: readonly StagedPack[] = [], npm?: NpmOptions): Promise<CheckResult> {
  const result: CheckResult = { schema: "aegis/staged-check-v1", profile: "builtin-text",
    status: "incomplete", scanned: 0, binaryExcluded: 0, gaps: [], packs: [], findings: [] };
  const seen = new Map<string, string>();
  const npmLocks: NpmLockInput[] = [];
  let npmStatus: PackCoverage["status"] = npm ? "incomplete" : "not-run";
  const npmFindings: CheckFinding[] = [];
  const npmGraphGaps: Gap[] = [];
  let changedPaths: string[] = [];
  const findings: NormalizedFinding[] = [];
  const scripts = new Set<string>();
  const capped: CappedMatches[] = [];
  const stagedDiff = () => git(cwd, ["diff", "--cached", "--raw", "--no-abbrev", "-z", "--no-renames",
    "--no-ext-diff", "--no-textconv", "--no-relative", "--ignore-submodules=none", "--"], 1024 * 1024);
  try {
    const initial = await stagedDiff();
    const { files, gaps, paths } = entries(UTF8.decode(initial));
    changedPaths = paths;
    result.gaps.push(...gaps);
    if (files.length > MAX_FILES) result.gaps.push({ reason: `more than ${MAX_FILES} staged files` });
    let total = 0;
    for (const { path, oid } of files.slice(0, MAX_FILES)) {
      findings.push(...scanPath(path));
      const size = Number(UTF8.decode(await git(cwd, ["cat-file", "-s", oid], 64)).trim());
      if (!Number.isSafeInteger(size) || size < 0 || size > MAX_BLOB || total + size > MAX_TOTAL) {
        result.gaps.push({ path, reason: "staged blob exceeds the size budget" });
        continue;
      }
      const bytes = await git(cwd, ["cat-file", "blob", oid], MAX_BLOB);
      if (bytes.length !== size) {
        result.gaps.push({ path, reason: "staged blob size changed" });
        continue;
      }
      total += bytes.length;
      if (bytes.includes(0)) {
        result.binaryExcluded++;
        continue;
      }
      let content: string;
      try {
        content = UTF8.decode(bytes);
      } catch {
        result.gaps.push({ path, reason: "staged content is not UTF-8 text" });
        continue;
      }
      if (isNpmLockPath(path)) npmLocks.push(describeStagedNpmLock(path, oid, bytes, content));
      result.scanned++;
      if (content.split("\n").some((line) => line.length > MAX_LINE)) {
        result.gaps.push({ path, reason: "one or more lines exceed the built-in scan limit" });
      }
      seen.set(path, content);
      findings.push(...scanContent(path, content, SCAN_OPTIONS, undefined, capped));
      const agent = scanAgentConfigFile(path, content, SCAN_OPTIONS, undefined, capped);
      findings.push(...agent.findings);
      for (const script of agent.scripts) scripts.add(script);
    }
    for (const path of scripts) {
      const content = seen.get(path);
      if (content !== undefined) findings.push(...scanAgentConfigFile(path, content, SCAN_OPTIONS, undefined, capped, true).findings);
    }
    for (const { ruleId, file, omitted, severity } of capped) {
      // Judged like a listed finding: a test or example path lowers it.
      const worst = applyPathContext({ scanner: ruleId.split("/")[0] as NormalizedFinding["scanner"], ruleId, message: "",
        severity, location: { file } });
      if (blocks(worst.severity)) {
        result.gaps.push({ path: file, reason: `${ruleId} matched too often to list, and a ${worst.severity} match was left out` });
      } else {
        result.omitted = (result.omitted ?? 0) + omitted;
      }
    }
    if (npm) {
      result.npmEngine = { id: npm.id };
      npmStatus = "incomplete";
      try {
        const root = UTF8.decode(await git(cwd, ["rev-parse", "--show-toplevel"], 4096)).replace(/\r?\n$/, "");
        const cache = npm.id === "builtin" ? await loadBuiltinNpmCache(root, npm.directory, npm.pin) : null;
        const trivy = npm.id === "trivy" ? await prepareStagedTrivy(root, npm.binary, npm.directory) : null;
        if (cache) result.npmEngine.manifestSha256 = cache.manifestSha256;
        // A changed manifest without its matching changed lock cannot be called checked.
        const unsupported = paths.some((path) => {
          if (isNpmLockPath(path)) return !npmLocks.some((lock) => lock.path === path && lock.shape === "v3-root-entry");
          if (!/(?:^|\/)package\.json$/.test(path)) return false;
          const prefix = path.slice(0, -"package.json".length);
          const manifest = seen.get(path);
          const locks = npmLocks.filter((lock) => lock.path === prefix + "package-lock.json" ||
            lock.path === prefix + "npm-shrinkwrap.json");
          return manifest === undefined || locks.length !== 1 || locks[0]?.shape !== "v3-root-entry" ||
            !stagedManifestAgrees(manifest, seen.get(locks[0].path)!);
        });
        const maxLocks = trivy ? 4 : 128;
        let complete = npmLocks.length > 0 && npmLocks.length <= maxLocks && !unsupported;
        for (const lock of npmLocks.slice(0, maxLocks)) {
          if (lock.shape !== "v3-root-entry") continue;
          const content = seen.get(lock.path)!;
          const match = cache ? matchStagedNpm(content, cache.entries) :
            await trivy!(lock.path.endsWith("npm-shrinkwrap.json") ? "npm-shrinkwrap.json" : "package-lock.json", content);
          if (match.incomplete) complete = false;
          if (match.unresolvedRequired) npmGraphGaps.push({
            path: lock.path, reason: "staged npm lock has unresolved required dependency entries",
          });
          for (const finding of match.findings) {
            if (npmFindings.length === 2048) { complete = false; break; }
            npmFindings.push({ path: lock.path, rule: finding.id, severity: finding.severity,
              message: `${finding.name}@${finding.version} matches the ${npm.id} offline advisory snapshot` });
          }
        }
        if (complete) npmStatus = "complete";
      } catch {
        result.gaps.push({ reason: "selected npm engine could not verify the cache, lockfile, or scan result" });
      }
    }
    if (!Buffer.from(initial).equals(Buffer.from(await stagedDiff()))) {
      if (npm) npmStatus = "incomplete";
      npmFindings.length = 0;
      npmGraphGaps.length = 0;
      result.gaps.push({ reason: "staging changed during the check; run it again" });
    } else if (npmLocks.length) {
      result.npmInputEvidence = { stagedDiffSha256: sha256(initial), locks: npmLocks };
    }
  } catch (error) {
    result.gaps.push({ reason: error instanceof Error ? error.message : "could not complete the staged check" });
  }
  result.packs = getStagedPackCoverage(changedPaths, required, result.gaps.length === 0);
  result.gaps.push(...npmGraphGaps);
  const npmCoverage = result.packs.find((pack) => pack.id === "npm-advisory");
  if (npm && npmCoverage) npmCoverage.status = npmStatus;
  for (const id of missingRequiredPacks(result.packs)) {
    if (id !== "builtin-text") result.gaps.push({ reason: "required pack " + id +
      (npmCoverage?.status === "not-run" ? " did not run" : " did not complete") });
  }
  result.findings = findings.map(applyPathContext).map((f) => ({
    path: f.location?.file ?? "", ...(f.location?.startLine ? { line: f.location.startLine } : {}),
    rule: f.ruleId, severity: f.severity, message: f.message,
  }));
  result.findings.push(...npmFindings);
  result.status = result.findings.some((f) => blocks(f.severity))
    ? "blocked" : result.gaps.length ? "incomplete" : "passed";
  return result;
}

export async function runCheck(args: string[]): Promise<number> {
  let staged = false;
  let json = false;
  let invalid = false;
  const npmArgs = new Map<string, string>();
  const require: StagedPack[] = [];
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    if (arg === "--staged" && !staged) staged = true;
    else if (arg === "--json" && !json) json = true;
    else if (arg === "--require-pack" || arg?.startsWith("--require-pack=")) {
      const value = arg === "--require-pack" ? args[++i] : arg.slice("--require-pack=".length);
      if (!value || !isStagedPack(value) || require.includes(value)) invalid = true;
      else require.push(value);
    } else if (arg && /^--npm-(?:engine|cache|manifest-sha256|trivy)(?:=|$)/.test(arg)) {
      const eq = arg.indexOf("=");
      const key = eq === -1 ? arg : arg.slice(0, eq);
      const value = eq === -1 ? args[++i] : arg.slice(eq + 1);
      if (!value || value.startsWith("--") || npmArgs.has(key)) invalid = true;
      else npmArgs.set(key, value);
    } else invalid = true;
  }
  let npm: NpmOptions | undefined;
  if (npmArgs.size) {
    const id = npmArgs.get("--npm-engine") ?? "builtin";
    const directory = npmArgs.get("--npm-cache");
    const pin = npmArgs.get("--npm-manifest-sha256");
    const binary = npmArgs.get("--npm-trivy");
    if (id === "builtin" && directory && pin && !binary) npm = { id, directory, pin };
    else if (id === "trivy" && directory && binary && !pin) npm = { id, directory, binary };
    else invalid = true;
  }
  if (!staged || invalid) {
    process.stderr.write(CHECK_HELP + "\n");
    return 2;
  }
  if (npm && !require.includes("npm-advisory")) require.push("npm-advisory");
  const result = await stagedCheck(process.cwd(), require, npm);
  if (json) {
    process.stdout.write(JSON.stringify(result) + "\n");
  } else {
    process.stdout.write(`Aegis staged: ${result.status} (${result.scanned} text files checked, ${result.binaryExcluded} binary files excluded)\n`);
    for (const { path, line, rule, severity, message } of result.findings) {
      process.stdout.write(`  ${severity.toUpperCase()} ${JSON.stringify(path)}${line ? ":" + line : ""} [${rule}] ${message}\n`);
    }
    if (result.omitted) process.stdout.write(`  ${result.omitted} more medium or lower matches not listed\n`);
    for (const pack of result.packs) {
      if (pack.id === "npm-advisory") {
        process.stdout.write("  " + pack.id + ": " + pack.status + (result.npmEngine ? " (" + result.npmEngine.id + ")" : "") + "\n");
      }
    }
    for (const { path, reason } of result.gaps) {
      process.stdout.write(`  coverage: ${path ? JSON.stringify(path) + ": " : ""}${reason}\n`);
    }
  }
  return result.status === "passed" ? 0 : result.status === "blocked" ? 1 : 3;
}
