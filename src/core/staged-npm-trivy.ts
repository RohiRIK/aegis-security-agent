import { lstat, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { readBounded, stagedRegistryPackages, under, type NpmFinding } from "./staged-npm-builtin.ts";

const validSeverity = new Set(["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"]);
const record = (x: unknown): x is Record<string, unknown> => x !== null && typeof x === "object" && !Array.isArray(x);

export function parseStagedTrivy(report: unknown, expected: readonly { name: string; version: string }[], lockName: string) {
  if (!record(report) || report.SchemaVersion !== 2 || !Array.isArray(report.Results)) throw new Error();
  const rows = report.Results.filter((r) => record(r) && r.Class === "lang-pkgs" && r.Type === "npm" && r.Target === lockName);
  if (rows.length !== 1 || !record(rows[0]) || !Array.isArray(rows[0].Packages)) throw new Error();
  const row = rows[0];
  const key = (name: string, version: string) => JSON.stringify([name, version]);
  const wanted = new Set(expected.map(({name, version}) => key(name, version)));
  const seen = new Set<string>();
  for (const pkg of row.Packages as unknown[]) {
    if (!record(pkg) || typeof pkg.Name !== "string" || typeof pkg.Version !== "string") throw new Error();
    seen.add(key(pkg.Name, pkg.Version));
  }
  let incomplete = [...wanted].some((entry) => !seen.has(entry));
  if (row.Vulnerabilities !== undefined && !Array.isArray(row.Vulnerabilities)) throw new Error();
  const findings: NpmFinding[] = [];
  for (const hit of (row.Vulnerabilities ?? []) as unknown[]) {
    if (!record(hit) || typeof hit.VulnerabilityID !== "string" || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(hit.VulnerabilityID) ||
        typeof hit.PkgName !== "string" || typeof hit.InstalledVersion !== "string" ||
        typeof hit.Severity !== "string" || !validSeverity.has(hit.Severity)) throw new Error();
    if (!wanted.has(key(hit.PkgName, hit.InstalledVersion)) || hit.Severity === "UNKNOWN" || findings.length >= 1024) {
      incomplete = true;
      continue;
    }
    findings.push({id: hit.VulnerabilityID, name: hit.PkgName, version: hit.InstalledVersion,
      severity: hit.Severity.toLowerCase() as NpmFinding["severity"]});
  }
  return { findings, incomplete };
}

export async function prepareStagedTrivy(root: string, binary: string, cache: string, now = Date.now(), scratch = tmpdir()) {
  if (!isAbsolute(binary) || !isAbsolute(cache)) throw new Error();
  const [base, exe, db, tempBase] = await Promise.all([realpath(root), realpath(binary), realpath(cache), realpath(scratch)]);
  if (under(base, exe) || under(base, db) || under(base, tempBase)) throw new Error();
  if (await realpath(join(db, "db")) !== join(db, "db")) throw new Error();
  const metadata = JSON.parse(new TextDecoder().decode(await readBounded(join(db, "db", "metadata.json"), 8192)));
  const updated = Date.parse(metadata.UpdatedAt);
  const expiry = Date.parse(metadata.NextUpdate);
  if (metadata.Version !== 2 || !Number.isFinite(updated) || !Number.isFinite(expiry) || updated > now || expiry <= now ||
      now - updated > 7 * 24 * 60 * 60 * 1000 || !(await lstat(join(db, "db", "trivy.db"))).isFile()) throw new Error();
  return async (lockName: "package-lock.json" | "npm-shrinkwrap.json", content: string) => {
    const input = stagedRegistryPackages(content);
    if (input.packages.length === 0) return { findings: [], incomplete: true, unresolvedRequired: input.unresolvedRequired };
    const dir = await mkdtemp(join(tempBase, "aegis-trivy-staged-"));
    try {
      const path = join(dir, lockName);
      const config = join(dir, "aegis-trivy.yaml");
      const ignore = join(dir, "aegis-trivy.ignore");
      const out = join(dir, "result.json");
      await Promise.all([writeFile(path, content, {mode: 0o600}), writeFile(config, "{}\n"), writeFile(ignore, "")]);
      const proc = Bun.spawn([exe, "fs", "--config", config, "--ignorefile", ignore, "--cache-dir", db,
        "--module-dir", join(dir, "modules"), "--skip-db-update", "--skip-java-db-update", "--skip-check-update",
        "--skip-vex-repo-update", "--skip-version-check", "--disable-telemetry", "--offline-scan",
        "--scanners", "vuln", "--include-dev-deps", "--list-all-pkgs", "--format", "json",
        "--exit-code", "0", "--timeout", "6s", "--output", out, path], {
        cwd: dir, env: {HOME: dir, PATH: "/usr/bin:/bin", TMPDIR: dir}, stdout: "ignore", stderr: "ignore",
      });
      const timer = setTimeout(() => proc.kill("SIGKILL"), 7000);
      try { if (await proc.exited !== 0) throw new Error(); } finally { clearTimeout(timer); }
      const report: unknown = JSON.parse(new TextDecoder("utf-8", {fatal: true}).decode(await readBounded(out, 24 * 1024 * 1024)));
      const parsed = parseStagedTrivy(report, input.packages, lockName);
      return { findings: parsed.findings, incomplete: input.incomplete || parsed.incomplete, unresolvedRequired: input.unresolvedRequired };
    } finally {
      await rm(dir, {recursive: true, force: true});
    }
  };
}
