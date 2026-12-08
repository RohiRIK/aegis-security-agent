import { expect, test } from "bun:test";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

const cli = join(import.meta.dir, "index.ts");

test("real scan and compare CLI use committed npm evidence, not a disappearing alert", async () => {
  const root = await mkdtemp(join(tmpdir(), "aegis-npm-cli-"));
  try {
    const repo = join(root, "demo"), bin = join(root, "bin"), home = join(root, "catalog");
    await mkdir(repo); await mkdir(bin);
    // Deterministic synthetic scanner; no network, package installation, or target code execution.
    await writeFile(join(bin, "trivy"), `#!/bin/sh
if [ "$1" = --version ]; then printf 'Version: 0.70.0\\n'; exit 0; fi
for dir do :; done
if [ "$AEGIS_TEST_SKIP_TARGET" = yes ]; then printf '%s\\n' '{"Results":[]}'; exit 0; fi
if grep -q '"1.0.0"' "$dir/package-lock.json"; then
  printf '%s\\n' '{"SchemaVersion":2,"Results":[{"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json","Vulnerabilities":[{"VulnerabilityID":"CVE-2099-1234","Severity":"HIGH","PkgName":"example-package","Title":"DO-NOT-COPY-RAW-SCANNER-TEXT","InstalledVersion":"1.0.0","FixedVersion":"1.0.1"}]}]}'
else
  printf '%s\\n' '{"Results":[{"Class":"lang-pkgs","Type":"npm","Target":"package-lock.json"}]}'
fi
`, { mode: 0o700 });
    const env = { ...process.env, PATH: `${bin}:${process.env.PATH}`, AEGIS_HOME: home, AEGIS_TOOLS_DIR: join(root, "tools"), AEGIS_TOOLS_AUTO_UPDATE: "0", GIT_CONFIG_GLOBAL: "/dev/null", GIT_CONFIG_NOSYSTEM: "1" };
    async function run(argv: string[], extra: Record<string, string> = {}) {
      const proc = Bun.spawn(argv, { cwd: repo, env: { ...env, ...extra }, stdin: "ignore", stdout: "pipe", stderr: "pipe" });
      const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
      if (code !== 0) throw new Error(`${argv[0]} failed ${code}: ${err}`);
      return out;
    }
    await run(["git", "init", "-q"]);
    async function save(version: string) {
      await writeFile(join(repo, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/example-package": { version } } }));
      await run(["git", "add", "package-lock.json"]);
      await run(["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid", "-c", "core.hooksPath=/dev/null", "commit", "-qm", version]);
    }
    const scan = async (skip = false) => JSON.parse(await run([process.execPath, cli, "scan", repo, "--scanners", "trivy", "--summary"], skip ? { AEGIS_TEST_SKIP_TARGET: "yes" } : {})).catalogPath.slice(home.length + 1) as string;
    await save("1.0.0"); const before = await scan();
    const source = JSON.parse(await run([process.execPath, cli, "review", "provenance", before]));
    expect(source.result.tools.find((t: { scanner: string }) => t.scanner === "trivy")).toMatchObject({ outputSchemaVersion: 2, advisoryDatabaseRevision: "unknown" });
    const ranked = JSON.parse(await run([process.execPath, cli, "review", "triage", before]));
    expect(ranked.result[0]).toMatchObject({ ordinal: 1, evidence: "revision-bound lockfile and scanner", relevance: "production reachability unknown" });
    const draft = await run([process.execPath, cli, "review", "note", before, "1"]);
    expect(draft).toContain("private review only");
    expect(draft).toContain("1.0.1");
    expect(draft).not.toContain("DO-NOT-COPY-RAW-SCANNER-TEXT");
    expect(draft).not.toContain(repo);
    await save("1.0.1"); const after = await scan();
    const comparable = await run([process.execPath, cli, "compare", before, after]);
    expect(comparable).toContain("Fix evidence found");
    expect(comparable).toContain("1.0.0 → 1.0.1");
    expect(comparable).toContain("deployment not checked");
    const missed = await scan(true);
    const gap = await run([process.execPath, cli, "compare", before, missed]);
    expect(gap).toContain("Inconclusive");
    expect(gap).not.toContain("Fix evidence found");
    await save("1.0.0"); const recurred = await scan();
    expect(await run([process.execPath, cli, "compare", recurred, before, after])).toContain("Recurrence reported (CVE-2099-1234 example-package)");
  } finally { await rm(root, { recursive: true, force: true }); }
});
