import { lstat, open, realpath } from "node:fs/promises";
import { constants } from "node:fs";
import { isAbsolute, join, relative, sep } from "node:path";
import { verifyOfflineNpmCache } from "./staged-npm-evidence.ts";

type Severity = "low" | "medium" | "high" | "critical";
type Advisory = { id: string; name: string; from: string; fixed?: string; severity: Severity };
export type NpmFinding = { id: string; name: string; version: string; severity: Severity };
type RecordValue = Record<string, unknown>;
const record = (x: unknown): x is RecordValue => x !== null && typeof x === "object" && !Array.isArray(x);
const component = /^(?:[a-z0-9][a-z0-9._-]*|@[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*)$/;
const version = /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/;
const severities = new Set<string>(["low", "medium", "high", "critical"]);
const utf8 = new TextDecoder("utf-8", { fatal: true });
export const under = (parent: string, child: string) => {
  const rel = relative(parent, child);
  return rel === "" || (rel !== ".." && !rel.startsWith(".." + sep) && !isAbsolute(rel));
};
function versionOrder(a: string, b: string): number {
  const av = a.split(".").map(Number);
  const bv = b.split(".").map(Number);
  return av[0]! - bv[0]! || av[1]! - bv[1]! || av[2]! - bv[2]!;
}

export async function readBounded(path: string, limit: number): Promise<Uint8Array> {
  // Disallow symlinks and non-regular files even on platforms without O_NOFOLLOW.
  const before = await lstat(path);
  if (!before.isFile() || before.size <= 0 || before.size > limit) throw new Error();
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const stat = await handle.stat();
    if (!stat.isFile() || stat.ino !== before.ino || stat.dev !== before.dev || stat.size !== before.size) throw new Error();
    const buf = Buffer.alloc(stat.size + 1);
    let pos = 0;
    while (pos < buf.length) {
      const { bytesRead } = await handle.read(buf, pos, buf.length - pos, pos);
      if (!bytesRead) break;
      pos += bytesRead;
    }
    if (pos !== stat.size) throw new Error();
    return buf.subarray(0, pos);
  } finally {
    await handle.close();
  }
}

export async function loadBuiltinNpmCache(root: string, directory: string, pin: string, now = Date.now()) {
  if (!isAbsolute(directory) || !/^[a-f0-9]{64}$/.test(pin)) throw new Error();
  const canonical = await realpath(directory);
  if (under(await realpath(root), canonical)) throw new Error();
  const manifest = await readBounded(join(canonical, "manifest.json"), 4096);
  const payload = await readBounded(join(canonical, "advisories.json"), 32 * 1024 * 1024);
  const verification = verifyOfflineNpmCache(manifest, payload, pin, now);
  if (!verification.ok) throw new Error();
  const parsed: unknown = JSON.parse(utf8.decode(payload));
  if (!record(parsed) || parsed.schema !== "aegis/npm-advisories-v1" ||
      !Array.isArray(parsed.entries) || parsed.entries.length > 100_000) throw new Error();
  const entries = new Map<string, Advisory[]>();
  for (const row of parsed.entries) {
    if (!record(row) || typeof row.id !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(row.id) ||
        typeof row.name !== "string" || row.name.length > 214 || !component.test(row.name) ||
        typeof row.from !== "string" || !version.test(row.from) ||
        (row.fixed !== undefined && (typeof row.fixed !== "string" || !version.test(row.fixed) || versionOrder(row.fixed, row.from) <= 0)) ||
        typeof row.severity !== "string" || !severities.has(row.severity)) throw new Error();
    const list = entries.get(row.name) ?? [];
    if (list.length === 128) throw new Error();
    list.push({ id: row.id, name: row.name, from: row.from, fixed: row.fixed as string | undefined, severity: row.severity as Severity });
    entries.set(row.name, list);
  }
  return { entries, manifestSha256: verification.manifestSha256 };
}

/** Small, offline matcher. Anything outside canonical registry lock entries stays incomplete. */
export function stagedRegistryPackages(text: string): { packages: { name: string; version: string }[]; incomplete: boolean } {
  const doc: unknown = JSON.parse(text);
  if (!record(doc) || doc.lockfileVersion !== 3 || !record(doc.packages) ||
      !Object.hasOwn(doc.packages, "") || !record(doc.packages[""])) throw new Error();
  let incomplete = false;
  const root = doc.packages[""];
  for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
    const deps = root[section];
    if (deps === undefined) continue;
    if (!record(deps) || Object.keys(deps).some((name) => name.length > 214 || !component.test(name) ||
        !Object.hasOwn(doc.packages as RecordValue, "node_modules/" + name))) incomplete = true;
  }
  const packages: { name: string; version: string }[] = [];
  const paths = Object.keys(doc.packages);
  if (paths.length > 12_000) throw new Error();
  for (const path of paths) {
    if (path === "") continue;
    const match = /(?:^|\/)node_modules\/((?:@[^/]+\/)?[^/]+)$/.exec(path);
    const name = match?.[1];
    const pkg = doc.packages[path];
    if (!name || name.length > 214 || !component.test(name) || !record(pkg) ||
        (pkg.name !== undefined && pkg.name !== name) || pkg.link || pkg.inBundle ||
        typeof pkg.version !== "string" || !version.test(pkg.version) || typeof pkg.resolved !== "string" ||
        pkg.resolved !== "https://registry.npmjs.org/" + name + "/-/" + name.split("/").at(-1) + "-" + pkg.version + ".tgz") {
      incomplete = true;
      continue;
    }
    packages.push({name, version: pkg.version});
  }
  return {packages, incomplete};
}

export function matchStagedNpm(text: string, entries: ReadonlyMap<string, readonly Advisory[]>) {
  const input = stagedRegistryPackages(text);
  let incomplete = input.incomplete;
  const findings = new Map<string, NpmFinding>();
  for (const {name, version: installed} of input.packages) {
    for (const advisory of entries.get(name) ?? []) {
      if (versionOrder(installed, advisory.from) >= 0 &&
          (advisory.fixed === undefined || versionOrder(installed, advisory.fixed) < 0)) {
        const key = [advisory.id, name, installed, advisory.severity].join(":");
        if (findings.size >= 1024 && !findings.has(key)) { incomplete = true; break; }
        findings.set(key, { id: advisory.id, name, version: installed, severity: advisory.severity });
      }
    }
  }
  return { findings: [...findings.values()], incomplete };
}

/** A lock for a staged manifest must agree about root dependency declarations. */
export function stagedManifestAgrees(manifestText: string, lockText: string): boolean {
  try {
    const manifest: unknown = JSON.parse(manifestText);
    const lock: unknown = JSON.parse(lockText);
    if (!record(manifest) || !record(lock) || !record(lock.packages) ||
        !Object.hasOwn(lock.packages, "") || !record(lock.packages[""])) return false;
    const root = lock.packages[""];
    for (const section of ["dependencies", "devDependencies", "optionalDependencies", "peerDependencies"]) {
      const a = manifest[section] ?? {};
      const b = root[section] ?? {};
      if (!record(a) || !record(b)) return false;
      const keys = Object.keys(a);
      if (keys.length !== Object.keys(b).length ||
          keys.some((k) => !Object.hasOwn(b, k) || typeof a[k] !== "string" || a[k] !== b[k])) return false;
    }
    return true;
  } catch {
    return false;
  }
}
