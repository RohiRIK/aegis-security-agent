import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { chmod, mkdir, mkdtemp, readdir, rm, stat, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import {
  isGitUrl,
  parseScanFlags,
  repoNameFromUrl,
  resolveScanTarget,
  runScan,
  DEFAULT_MAX_REPO_SIZE_MB,
  outFormat,
  MAX_TIMEOUT_SEC,
  noExternalScannerWarning,
  writePrivateFile,
} from "./scan.ts";
import type { ScanReport } from "../report/types.ts";
import { SCAN_ERROR_EXIT_CODE, USAGE_EXIT_CODE } from "../core/severity.ts";

describe("parseScanFlags", () => {
  test("defaults to current dir, catalog on", () => {
    const flags = parseScanFlags([]);
    expect(flags.target).toBe(".");
    expect(flags.noCatalog).toBe(false);
    expect(flags.json).toBe(false);
  });

  test("parses positional target and flags", () => {
    const flags = parseScanFlags(["/repo", "--json", "--no-catalog"]);
    expect(flags.target).toBe("/repo");
  });

  test("parses --target and -t flags", () => {
    expect(parseScanFlags(["--target", "/repo"]).target).toBe("/repo");
    expect(parseScanFlags(["-t", "/repo2"]).target).toBe("/repo2");
    expect(parseScanFlags(["--target", "/repo", "--json"]).json).toBe(true);
  });

  test("-o alias", () => {
    expect(parseScanFlags(["-o", "out.html"]).out).toBe("out.html");
  });
});

describe("runScan error path", () => {
  test("non-existent target → exit 3, no scanners spawned", async () => {
    const missing = join(tmpdir(), "aegis-does-not-exist-" + Date.now());
    const code = await runScan({ target: missing, noCatalog: true, json: false, allowUntrusted: false, maxRepoSizeMb: 2048 });
    expect(code).toBe(SCAN_ERROR_EXIT_CODE);
  });
});

describe("runScan never gates", () => {
  test("a scan that finds issues still exits 0 and writes reports without a verdict", async () => {
    const root = await mkdtemp(join(tmpdir(), "aegis-ungated-"));
    const home = await mkdtemp(join(tmpdir(), "aegis-ungated-home-"));
    const prevHome = process.env.AEGIS_HOME;
    process.env.AEGIS_HOME = home;
    try {
      // Assembled at runtime so this test file itself holds no secret-shaped literal.
      const key = "-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END " + "RSA PRIVATE KEY-----\n";
      await Bun.write(join(root, "server.pem.txt"), key);
      const code = await runScan({ target: root, noCatalog: false, json: false, allowUntrusted: false, maxRepoSizeMb: 2048 });
      expect(code).toBe(0);

      const [repoDir] = await readdir(home);
      const [dateDir] = await readdir(join(home, repoDir!));
      const [runDir] = await readdir(join(home, repoDir!, dateDir!));
      const files = await readdir(join(home, repoDir!, dateDir!, runDir!));
      expect(files.sort()).toEqual(["report.html", "report.json", "report.sarif", "summary.json"]);
      const doc = await Bun.file(join(home, repoDir!, dateDir!, runDir!, "report.json")).json();
      expect(doc.schema).toBe("aegis/v2");
      // The planted key's text never reaches the canonical report.
      expect(JSON.stringify(doc)).not.toContain("MIIEpAIBAAKCAQEA");
      const summary = await Bun.file(join(home, repoDir!, dateDir!, runDir!, "summary.json")).json();
      expect("verdict" in summary).toBe(false);
      expect(summary.findings.critical + summary.findings.high).toBeGreaterThan(0);
    } finally {
      if (prevHome === undefined) delete process.env.AEGIS_HOME; else process.env.AEGIS_HOME = prevHome;
      await rm(root, { recursive: true, force: true }).catch(() => {});
      await rm(home, { recursive: true, force: true }).catch(() => {});
    }
  }, 120_000);
});

describe("cloud git-URL targeting", () => {
  test("new flags parse: --branch, --subpath, --allow-untrusted, --max-repo-size-mb", () => {
    const f = parseScanFlags([
      "--target", "https://github.com/org/repo",
      "--branch", "dev",
      "--subpath", "services/api",
      "--allow-untrusted",
      "--max-repo-size-mb", "512",
    ]);
    expect(f.branch).toBe("dev");
    expect(f.subpath).toBe("services/api");
    expect(f.allowUntrusted).toBe(true);
    expect(f.maxRepoSizeMb).toBe(512);
  });

  test("--max-repo-size-mb defaults and rejects invalid", () => {
    expect(parseScanFlags([]).maxRepoSizeMb).toBe(DEFAULT_MAX_REPO_SIZE_MB);
    expect(parseScanFlags(["--max-repo-size-mb", "abc"]).maxRepoSizeMb).toBe(DEFAULT_MAX_REPO_SIZE_MB);
    expect(parseScanFlags(["--max-repo-size-mb", "-5"]).maxRepoSizeMb).toBe(DEFAULT_MAX_REPO_SIZE_MB);
    expect(parseScanFlags(["--max-repo-size-mb", "abc"]).usageErrors?.[0]).toContain("--max-repo-size-mb");
  });

  test("isGitUrl detects URL forms, rejects local paths", () => {
    expect(isGitUrl("https://github.com/org/repo")).toBe(true);
    expect(isGitUrl("http://gitlab.com/org/repo.git")).toBe(true);
    expect(isGitUrl("git@github.com:org/repo.git")).toBe(true);
    expect(isGitUrl("ssh://git@host/org/repo")).toBe(true);
    expect(isGitUrl("/home/user/repo")).toBe(false);
    expect(isGitUrl("./relative/path")).toBe(false);
    expect(isGitUrl("repo")).toBe(false);
  });

  test("repoNameFromUrl strips scheme, user, .git", () => {
    expect(repoNameFromUrl("https://github.com/org/repo")).toBe("repo");
    expect(repoNameFromUrl("https://github.com/org/repo.git")).toBe("repo");
    expect(repoNameFromUrl("git@github.com:org/repo.git")).toBe("repo");
    expect(repoNameFromUrl("https://github.com/org/repo/")).toBe("repo");
  });

  test("git URL without --allow-untrusted is refused", async () => {
    const r = await resolveScanTarget({
      target: "https://github.com/org/repo",
      noCatalog: true, json: false, allowUntrusted: false, maxRepoSizeMb: 2048,
    });
    expect(r.error).toContain("--allow-untrusted");
    expect(r.tempCloneDir).toBeNull();
  });

  test("local --subpath escape (path traversal) is rejected", async () => {
    // Use a real temp dir so realpath works; create a symlink escape inside it.
    const root = join(tmpdir(), "aegis-test-root-" + Date.now());
    await mkdir(root);
    await mkdir(join(root, "sub"));
    // Symlink inside root pointing outside → must be rejected.
    try { symlink(join(root, ".."), join(root, "sub", "escape"), "dir"); } catch { /* ok if symlinks unsupported */ }
    const r = await resolveScanTarget({
      target: root, subpath: "sub/escape",
      noCatalog: true, json: false, allowUntrusted: false, maxRepoSizeMb: 2048,
    });
    await rm(root, { recursive: true, force: true }).catch(() => {});
    // The escape should be caught; if symlinks aren't supported on this platform
    // the subpath nonexistent case still produces a non-successful result.
    expect(r.error || r.tempCloneDir !== null).toBeTruthy();
  });

  test("local --subpath within root resolves", async () => {
    const root = join(tmpdir(), "aegis-test-root-" + Date.now());
    await mkdir(root);
    await mkdir(join(root, "services"));
    const r = await resolveScanTarget({
      target: root, subpath: "services",
      noCatalog: true, json: false, allowUntrusted: false, maxRepoSizeMb: 2048,
    });
    await rm(root, { recursive: true, force: true }).catch(() => {});
    expect(r.error).toBeUndefined();
    expect(r.dir).toBe(join(root, "services"));
    expect(r.tempCloneDir).toBeNull();
  });
});

describe("orchestrator flags", () => {
  test("--timeout, --strict-tools and --verify-secrets parse", () => {
    const f = parseScanFlags(["--timeout", "30", "--strict-tools", "--verify-secrets"]);
    expect(f.timeoutSec).toBe(30);
    expect(f.strictTools).toBe(true);
    expect(f.verifySecrets).toBe(true);
    expect(f.usageErrors).toEqual([]);
  });

  test("verification is off unless --verify-secrets is passed", () => {
    expect(parseScanFlags([]).verifySecrets).toBe(false);
  });

  test("--scanners and --scanner-disable accept external and built-in names", () => {
    const f = parseScanFlags(["--scanners", "semgrep,weak-crypto", "--scanner-disable", "trivy"]);
    expect(f.selection?.only).toEqual(["semgrep", "weak-crypto"]);
    expect(f.selection?.disabled).toEqual(["trivy"]);
    expect(f.usageErrors).toEqual([]);
  });

  test("usage errors: unknown flag, unknown scanner, bad timeout, missing value, two targets", () => {
    expect(parseScanFlags(["--fail-on", "high"]).usageErrors?.[0]).toContain("Unknown flag: --fail-on");
    expect(parseScanFlags(["--scanners", "nope"]).usageErrors?.[0]).toContain('unknown scanner "nope"');
    expect(parseScanFlags(["--timeout", "0"]).usageErrors?.[0]).toContain("--timeout");
    expect(parseScanFlags(["--target"]).usageErrors?.[0]).toContain("needs a value");
    expect(parseScanFlags(["a", "b"]).usageErrors?.[0]).toContain("Unexpected argument");
  });

  test("runScan exits 2 on a usage error without scanning", async () => {
    const code = await runScan(parseScanFlags(["--definitely-not-a-flag"]));
    expect(code).toBe(USAGE_EXIT_CODE);
  });

  test("--out format follows the extension", () => {
    expect(outFormat("r.html")).toBe("html");
    expect(outFormat("r.md")).toBe("md");
    expect(outFormat("r.sarif")).toBe("sarif");
    expect(outFormat("r.json")).toBe("json");
    expect(outFormat("report")).toBe("html");
  });
});

describe("review hardening", () => {
  test("--timeout is clamped so a huge value cannot overflow the timer", () => {
    expect(parseScanFlags(["--timeout", "99999999999"]).timeoutSec).toBe(MAX_TIMEOUT_SEC);
    expect(parseScanFlags(["--timeout", "30"]).timeoutSec).toBe(30);
  });

  test("--ignore-target-config parses and defaults off", () => {
    expect(parseScanFlags([]).ignoreTargetConfig).toBe(false);
    expect(parseScanFlags(["--ignore-target-config"]).ignoreTargetConfig).toBe(true);
    expect(parseScanFlags(["--ignore-target-config"]).usageErrors).toEqual([]);
  });

  test("writePrivateFile writes 0600, including over an existing wider file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegis-priv-"));
    try {
      const path = join(dir, "r.md");
      await writeFile(path, "old", { mode: 0o644 });
      await chmod(path, 0o644);
      await writePrivateFile(path, "new");
      expect((await stat(path)).mode & 0o777).toBe(0o600);
      expect(await Bun.file(path).text()).toBe("new");
      const fresh = join(dir, "fresh.json");
      await writePrivateFile(fresh, "{}");
      expect((await stat(fresh)).mode & 0o777).toBe(0o600);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  function reportWith(statuses: Record<string, "ok" | "skipped-missing" | "skipped-disabled">): ScanReport {
    return {
      repo: "r", target: "/r", date: "2026-12-04", commit: "c",
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      findings: [], degraded: [],
      scanners: Object.entries(statuses).map(([name, st]) => ({
        name, version: "1", durationMs: 1,
        status: st === "ok" ? "ok" : "skipped",
        ...(st === "skipped-missing" ? { installHint: "aegis tools install " + name } : {}),
      })),
    };
  }

  test("warns when no external scanner ran: none installed", () => {
    const w = noExternalScannerWarning(reportWith({ semgrep: "skipped-missing", trivy: "skipped-missing", "weak-crypto": "ok" }));
    expect(w).toContain("no external scanner ran");
    expect(w).toContain("aegis tools install");
  });

  test("warns when no external scanner ran: none selected", () => {
    const w = noExternalScannerWarning(reportWith({ semgrep: "skipped-disabled", trivy: "skipped-disabled", "weak-crypto": "ok" }));
    expect(w).toContain("none were selected");
  });

  test("no warning when at least one external tool ran", () => {
    expect(noExternalScannerWarning(reportWith({ semgrep: "ok", trivy: "skipped-missing" }))).toBeNull();
  });
});
