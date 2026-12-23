import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import crypto from "node:crypto";
import { chmod, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import * as manager from "./provisioner/manager.ts";
import {
  SCANNER_BUDGETS,
  scannerRunner,
  runScannerWithTimeout,
  resolveScanner,
  wrapSemgrep,
  wrapTrivy,
  wrapTrufflehog,
  trufflehogArgv,
  gitGuardEnv,
  getScannerVersionSafe,
  installScanSignalHandlers,
  interruptedExitCode,
  runTrackedCommandCapture,
  type ScannerResult,
} from "./scanner.ts";

const okResult: ScannerResult = {
  status: "ok",
  exitCode: 0,
  stdout: "",
  stderr: "",
  degraded: false,
  durationMs: 1,
};

async function processExists(pid: number): Promise<boolean> {
  const proc = Bun.spawn(["kill", "-0", String(pid)], {
    stdout: "ignore",
    stderr: "ignore",
  });

  return (await proc.exited) === 0;
}

describe("runScannerWithTimeout", () => {
  test("returns ok result when process completes within budget", async () => {
    const result = await runScannerWithTimeout(
      ["bash", "-c", "printf 'scanner-stdout'; printf 'scanner-stderr' >&2; exit 7"],
      1_000,
    );

    expect(result.status).toBe("ok");
    expect(result.stdout).toBe("scanner-stdout");
    expect(result.stderr).toBe("scanner-stderr");
    expect(result.exitCode).toBe(7);
    expect(result.degraded).toBe(false);
    expect(result.durationMs).toBeGreaterThanOrEqual(0);
  });

  test("degrades instead of throwing when the binary is missing", async () => {
    const result = await runScannerWithTimeout(["aegis-nonexistent-binary-xyz", "--version"], 1_000);

    expect(result.status).toBe("error");
    expect(result.degraded).toBe(true);
    expect(result.exitCode).toBe(-1);
  });

  test("returns timeout result when process exceeds budget", async () => {
    const result = await runScannerWithTimeout(["bash", "-c", "sleep 10"], 200);

    expect(result).toEqual({
      status: "timeout",
      exitCode: -1,
      stdout: "",
      stderr: "",
      degraded: true,
      durationMs: 200,
    });
  });

  test("kills the child process on timeout", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "scanner-timeout-"));
    const pidFile = join(tempDir, "scanner.pid");

    try {
      const startedAt = performance.now();
      const result = await runScannerWithTimeout(
        ["bash", "-c", `echo $$ > ${JSON.stringify(pidFile)}; exec sleep 10`],
        200,
      );
      const elapsedMs = performance.now() - startedAt;

      expect(result.status).toBe("timeout");
      expect(elapsedMs).toBeLessThan(2_000);

      const pidText = (await readFile(pidFile, "utf8")).trim();
      const pid = Number(pidText);

      expect(Number.isFinite(pid)).toBe(true);

      const deadline = Date.now() + 1_000;
      let alive = true;
      while (Date.now() < deadline) {
        alive = await processExists(pid);
        if (!alive) {
          break;
        }
        await Bun.sleep(25);
      }

      expect(alive).toBe(false);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("a timeout kills grandchildren too (the whole process group)", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "scanner-group-"));
    const pidFile = join(tempDir, "grandchild.pid");
    try {
      // The shell forks a background `sleep` (the "worker") and waits for it,
      // like Semgrep and its job processes.
      const result = await runScannerWithTimeout(
        ["bash", "-c", `sleep 30 & echo $! > ${JSON.stringify(pidFile)}; wait`],
        300,
      );
      expect(result.status).toBe("timeout");
      const pid = Number((await readFile(pidFile, "utf8")).trim());
      expect(Number.isFinite(pid)).toBe(true);

      const deadline = Date.now() + 2_000;
      let alive = true;
      while (Date.now() < deadline) {
        alive = await processExists(pid);
        if (!alive) break;
        await Bun.sleep(25);
      }
      expect(alive).toBe(false);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("escalates to SIGKILL when the tool ignores SIGTERM", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "scanner-kill9-"));
    const pidFile = join(tempDir, "stubborn.pid");
    try {
      const startedAt = performance.now();
      const result = await runScannerWithTimeout(
        ["bash", "-c", `trap '' TERM; echo $$ > ${JSON.stringify(pidFile)}; while true; do sleep 0.1; done`],
        300,
        { killGraceMs: 200 },
      );
      expect(result.status).toBe("timeout");
      expect(performance.now() - startedAt).toBeLessThan(3_000);
      const pid = Number((await readFile(pidFile, "utf8")).trim());
      const deadline = Date.now() + 2_000;
      let alive = true;
      while (Date.now() < deadline) {
        alive = await processExists(pid);
        if (!alive) break;
        await Bun.sleep(25);
      }
      expect(alive).toBe(false);
    } finally {
      await rm(tempDir, { recursive: true, force: true });
    }
  });

  test("timeout result includes degraded marker", async () => {
    const result = await runScannerWithTimeout(["bash", "-c", "sleep 10"], 200);

    expect(result.degraded).toBe(true);
  });
});

describe("scanner child environment", () => {
  test("turns off Semgrep's network version check unless the user set it", async () => {
    const prev = process.env.SEMGREP_ENABLE_VERSION_CHECK;
    try {
      delete process.env.SEMGREP_ENABLE_VERSION_CHECK;
      const off = await runTrackedCommandCapture(["sh", "-c", "printf %s \"$SEMGREP_ENABLE_VERSION_CHECK\""]);
      expect(off.stdout).toBe("0");
      process.env.SEMGREP_ENABLE_VERSION_CHECK = "1";
      const kept = await runTrackedCommandCapture(["sh", "-c", "printf %s \"$SEMGREP_ENABLE_VERSION_CHECK\""]);
      expect(kept.stdout).toBe("1");
    } finally {
      if (prev === undefined) delete process.env.SEMGREP_ENABLE_VERSION_CHECK;
      else process.env.SEMGREP_ENABLE_VERSION_CHECK = prev;
    }
  });
});

describe("scanner wrappers", () => {
  let ensureSpy: ReturnType<typeof spyOn>;

  beforeEach(() => {
    ensureSpy = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
  });

  afterEach(() => {
    ensureSpy.mockRestore();
  });

  test("wrapSemgrep uses 120000ms budget", async () => {
    const runnerSpy = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(okResult);
    const versionSpy = spyOn(scannerRunner, "getScannerVersion").mockResolvedValue("1.0.0");
    const targetPath = `src/example-${crypto.randomUUID()}.py`;

    try {
      await wrapSemgrep(targetPath);

      expect(runnerSpy).toHaveBeenCalledWith(
        [await resolveScanner("semgrep"), "scan", "--config=p/security-audit", "--config=p/secrets", "--config=p/javascript", "--json", "--metrics=off", targetPath],
        SCANNER_BUDGETS.semgrep,
        {},
      );
    } finally {
      runnerSpy.mockRestore();
      versionSpy.mockRestore();
    }
  });

  test("wrapTrivy uses 60000ms budget", async () => {
    const runnerSpy = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(okResult);
    const versionSpy = spyOn(scannerRunner, "getScannerVersion").mockResolvedValue("0.50.0");
    const targetPath = `/tmp/scan-dir-${crypto.randomUUID()}`;

    try {
      await wrapTrivy(["fs", "--format", "json", targetPath]);

      expect(runnerSpy).toHaveBeenCalledWith(
        [await resolveScanner("trivy"), "fs", "--format", "json", targetPath],
        SCANNER_BUDGETS.trivy,
        {},
      );
    } finally {
      runnerSpy.mockRestore();
      versionSpy.mockRestore();
    }
  });

  test("wrapTrufflehog never caches raw stdout (secrets scanner)", async () => {
    // Raw trufflehog output embeds plaintext secrets — it must never be
    // persisted to the on-disk scan cache, so every call re-runs the scanner
    // (no cache read/write path).
    const secretStdout = JSON.stringify({ DetectorName: "AWS", Verified: true, Raw: "AKIA-should-never-persist" });
    const runnerSpy = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue({
      ...okResult,
      stdout: secretStdout,
    });
    const versionSpy = spyOn(scannerRunner, "getScannerVersion").mockResolvedValue("3.0.0");
    const targetPath = `/tmp/scan-dir-${crypto.randomUUID()}`;

    try {
      const first = await wrapTrufflehog(targetPath);
      const second = await wrapTrufflehog(targetPath);

      // Runner invoked on both calls — proves no cache hit served the second.
      expect(runnerSpy).toHaveBeenCalledTimes(2);
      expect(first.stdout).toBe(secretStdout);
      expect(second.stdout).toBe(secretStdout);
      expect(runnerSpy).toHaveBeenCalledWith(
        [await resolveScanner("trufflehog"), "filesystem", "--json", "--no-update", "--no-verification", targetPath],
        SCANNER_BUDGETS.trufflehog,
      );
    } finally {
      runnerSpy.mockRestore();
      versionSpy.mockRestore();
    }
  });
});

describe("an untrusted target cannot steer the external tools", () => {
  test("Semgrep and Trivy run outside the target, and Semgrep ignores its comments and ignore files", async () => {
    const run = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(okResult);
    const ensure = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    try {
      await wrapSemgrep("/repo", { trustTargetConfig: false });
      await wrapTrivy(["fs", "/repo"], { trustTargetConfig: false });
      const [semgrep, trivy] = run.mock.calls;
      expect(semgrep![0]).toContain("--disable-nosem");
      expect(semgrep![0]).toContain("--x-ignore-semgrepignore-files");
      expect(semgrep![2]).toEqual({ cwd: "/" });
      expect(trivy![2]).toEqual({ cwd: "/" });
    } finally {
      run.mockRestore();
      ensure.mockRestore();
    }
  });

  test("git started by a tool does not run the repo's fsmonitor command", async () => {
    const root = await mkdtemp(join(tmpdir(), "aegis-git-guard-"));
    try {
      const marker = join(root, "ran");
      await writeFile(join(root, "fsmonitor.sh"), `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 });
      const repo = join(root, "repo");
      Bun.spawnSync(["git", "init", "-q", repo]);
      Bun.spawnSync(["git", "-C", repo, "config", "core.fsmonitor", join(root, "fsmonitor.sh")]);
      await writeFile(join(repo, "a.txt"), "a");
      Bun.spawnSync(["git", "-C", repo, "add", "a.txt"]);
      await rm(marker, { force: true });

      const result = await runScannerWithTimeout(["git", "-C", repo, "status", "--porcelain"], 10_000);
      expect(result.exitCode).toBe(0);
      expect(await Bun.file(marker).exists()).toBe(false);
      // Control: the same command without the guard does run it.
      Bun.spawnSync(["git", "-C", repo, "status", "--porcelain"]);
      expect(await Bun.file(marker).exists()).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("gitGuardEnv adds to git settings the user already passes", () => {
    const env = gitGuardEnv({ GIT_CONFIG_COUNT: "1", GIT_CONFIG_KEY_0: "safe.directory", GIT_CONFIG_VALUE_0: "*" });
    expect(env.GIT_CONFIG_COUNT).toBe("3");
    expect(env.GIT_CONFIG_KEY_0).toBeUndefined();
    expect(env.GIT_CONFIG_KEY_1).toBe("core.fsmonitor");
    expect(env.GIT_NO_LAZY_FETCH).toBe("1");
    expect(env.GIT_ALLOW_PROTOCOL).toBe("");
  });
});

describe("trufflehogArgv", () => {
  test("always passes --no-update and, by default, --no-verification", () => {
    expect(trufflehogArgv("th", "/repo")).toEqual(["th", "filesystem", "--json", "--no-update", "--no-verification", "/repo"]);
  });

  test("only an explicit opt-in drops --no-verification; --no-update stays", () => {
    const argv = trufflehogArgv("th", "/repo", true);
    expect(argv).not.toContain("--no-verification");
    expect(argv).toContain("--no-update");
  });

  test("wrapTrufflehog forwards the opt-in and a custom timeout", async () => {
    const runnerSpy = spyOn(scannerRunner, "runScannerWithTimeout").mockResolvedValue(okResult);
    const ensureSpy = spyOn(manager, "ensureLatest").mockResolvedValue(undefined);
    try {
      await wrapTrufflehog("/repo", { verification: true, timeoutMs: 5_000 });
      const [argv, budget] = runnerSpy.mock.calls[0] as [string[], number];
      expect(argv).not.toContain("--no-verification");
      expect(argv).toContain("--no-update");
      expect(budget).toBe(5_000);
    } finally {
      runnerSpy.mockRestore();
      ensureSpy.mockRestore();
    }
  });
});

describe("resolveScanner", () => {
  test("returns provisioned path or bare name for known scanner", async () => {
    const result = await resolveScanner("trivy");
    expect(typeof result).toBe("string");
    expect(result.length).toBeGreaterThan(0);
  });

  test("returns bare scanner name as fallback for unknown scanner", async () => {
    const result = await resolveScanner("unknown-scanner-xyz");
    expect(result).toBe("unknown-scanner-xyz");
  });
});

describe("interrupt state", () => {
  // `runScan` in an earlier test file may have installed the real handlers
  // (which call process.exit) in this process; remove them first.
  beforeEach(() => installScanSignalHandlers(() => {})());

  test("a handled signal does not leave the process reporting 'interrupted' once exit returns", async () => {
    const codes: number[] = [];
    const uninstall = installScanSignalHandlers((code) => {
      // While the handler runs, the interrupted exit code is visible to runScan.
      expect(interruptedExitCode()).toBe(code);
      codes.push(code);
    });
    try {
      expect(interruptedExitCode()).toBeUndefined();
      process.emit("SIGTERM");
      const deadline = Date.now() + 3_000;
      while (codes.length === 0 && Date.now() < deadline) await Bun.sleep(10);
      expect(codes).toEqual([143]);
      // exit() returned (it would not in production): the state is reset.
      await Bun.sleep(10);
      expect(interruptedExitCode()).toBeUndefined();
      // And a later signal is handled afresh, not as a "second signal".
      process.emit("SIGINT");
      const later = Date.now() + 3_000;
      while (codes.length === 1 && Date.now() < later) await Bun.sleep(10);
      expect(codes).toEqual([143, 130]);
    } finally {
      uninstall();
    }
    expect(interruptedExitCode()).toBeUndefined();
  });

  test("installing twice returns the same uninstall; uninstalling removes the listeners", () => {
    const before = process.listenerCount("SIGTERM");
    const first = installScanSignalHandlers(() => {});
    const second = installScanSignalHandlers(() => {});
    expect(second).toBe(first);
    expect(process.listenerCount("SIGTERM")).toBe(before + 1);
    first();
    expect(process.listenerCount("SIGTERM")).toBe(before);
  });
});

describe("interrupting aegis scan", () => {
  async function runInterrupted(signal: "SIGTERM" | "SIGINT") {
    const tempDir = await mkdtemp(join(tmpdir(), "scanner-signal-"));
    const pidFile = join(tempDir, "grandchild.pid");
    const script = join(tempDir, "parent.ts");
    // The parent stands in for `aegis scan`: it installs the handlers and runs
    // a tool whose shell forks a background worker, like Semgrep does.
    await Bun.write(
      script,
      `import { installScanSignalHandlers, runScannerWithTimeout } from ${JSON.stringify(join(import.meta.dir, "scanner.ts"))};
installScanSignalHandlers();
await runScannerWithTimeout(["bash", "-c", ${JSON.stringify(`sleep 30 & echo $! > ${JSON.stringify(pidFile)}; wait`)}], 60_000);
`,
    );
    const parent = Bun.spawn([process.execPath, script], { stdout: "ignore", stderr: "pipe" });
    try {
      let pid = NaN;
      const ready = Date.now() + 10_000;
      while (Date.now() < ready) {
        const text = await readFile(pidFile, "utf8").catch(() => "");
        pid = Number(text.trim());
        if (text.trim() && Number.isFinite(pid)) break;
        await Bun.sleep(25);
      }
      expect(Number.isFinite(pid)).toBe(true);
      expect(await processExists(pid)).toBe(true);

      parent.kill(signal);
      const code = await parent.exited;

      const deadline = Date.now() + 3_000;
      let alive = true;
      while (Date.now() < deadline) {
        alive = await processExists(pid);
        if (!alive) break;
        await Bun.sleep(25);
      }
      return { code, grandchildAlive: alive, stderr: await new Response(parent.stderr).text() };
    } finally {
      parent.kill("SIGKILL");
      await rm(tempDir, { recursive: true, force: true });
    }
  }

  test("SIGTERM to the parent stops the tool's whole process group and exits 143", async () => {
    const r = await runInterrupted("SIGTERM");
    expect(r.code).toBe(143);
    expect(r.grandchildAlive).toBe(false);
    expect(r.stderr).toContain("SIGTERM: stopping 1 running tool(s)");
  }, 20_000);

  test("SIGINT (Ctrl-C) does the same and exits 130", async () => {
    const r = await runInterrupted("SIGINT");
    expect(r.code).toBe(130);
    expect(r.grandchildAlive).toBe(false);
  }, 20_000);

  test("SIGTERM during a --version probe stops that process and exits 143", async () => {
    const tempDir = await mkdtemp(join(tmpdir(), "scanner-version-sig-"));
    const bin = join(tempDir, "hang-version");
    const pidFile = join(tempDir, "version.pid");
    await Bun.write(bin, `#!/usr/bin/env bash
echo $$ > ${JSON.stringify(pidFile)}
sleep 30
`);
    await chmod(bin, 0o755);
    const script = join(tempDir, "parent.ts");
    await Bun.write(
      script,
      `import { installScanSignalHandlers, getScannerVersionSafe } from ${JSON.stringify(join(import.meta.dir, "scanner.ts"))};
installScanSignalHandlers();
await getScannerVersionSafe(${JSON.stringify(bin)});
`,
    );
    const parent = Bun.spawn([process.execPath, script], { stdout: "ignore", stderr: "pipe" });
    try {
      let pid = NaN;
      const ready = Date.now() + 10_000;
      while (Date.now() < ready) {
        const text = await readFile(pidFile, "utf8").catch(() => "");
        pid = Number(text.trim());
        if (text.trim() && Number.isFinite(pid)) break;
        await Bun.sleep(25);
      }
      expect(Number.isFinite(pid)).toBe(true);
      expect(await processExists(pid)).toBe(true);

      parent.kill("SIGTERM");
      const code = await parent.exited;
      expect(code).toBe(143);

      const deadline = Date.now() + 3_000;
      let alive = true;
      while (Date.now() < deadline) {
        alive = await processExists(pid);
        if (!alive) break;
        await Bun.sleep(25);
      }
      expect(alive).toBe(false);
    } finally {
      parent.kill("SIGKILL");
      await rm(tempDir, { recursive: true, force: true });
    }
  }, 20_000);
});
