import { afterEach, beforeEach, describe, expect, mock, spyOn, test } from "bun:test";
import { chmod, mkdtemp, mkdir, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import * as downloader from "./downloader.ts";
import { getToolPath } from "./platform.ts";
import * as platform from "./platform.ts";
import * as semgrepModule from "./semgrep.ts";
import * as pythonTool from "./python-tool.ts";
import * as manager from "./manager.ts";
import {
  _resetAutoUpdateCache,
  behindPin,
  ensureLatest,
  findOlderCopies,
  getToolStatus,
  installTool,
  listTools,
  removeTool,
  resolveToolPath,
} from "./manager.ts";

type SpawnResult = {
  exitCode: number;
  stdout?: string;
  stderr?: string;
};

const originalToolsDir = process.env.AEGIS_TOOLS_DIR;

function streamFromText(text: string): ReadableStream<Uint8Array> {
  return new ReadableStream({
    start(controller) {
      controller.enqueue(new TextEncoder().encode(text));
      controller.close();
    },
  });
}

function makeProcess(result: SpawnResult): any {
  return {
    exited: Promise.resolve(result.exitCode),
    stdout: streamFromText(result.stdout ?? ""),
    stderr: streamFromText(result.stderr ?? ""),
    kill() {},
  };
}

async function createExecutable(filePath: string, contents = "#!/bin/sh\nexit 0\n"): Promise<void> {
  await mkdir(dirname(filePath), { recursive: true });
  await Bun.write(filePath, contents);
  await chmod(filePath, 0o755);
}

beforeEach(async () => {
  _resetAutoUpdateCache();
  // Hermetic: force auto-update ON so tests never depend on the
  // AEGIS_TOOLS_AUTO_UPDATE environment variable.
  manager._setAutoUpdateOverride(true);
  process.env.AEGIS_TOOLS_DIR = await mkdtemp(join(tmpdir(), "aegis-provisioner-"));
});

afterEach(async () => {
  manager._setAutoUpdateOverride(undefined);
  mock.restore();

  if (process.env.AEGIS_TOOLS_DIR) {
    await rm(process.env.AEGIS_TOOLS_DIR, { recursive: true, force: true });
  }

  if (originalToolsDir === undefined) {
    delete process.env.AEGIS_TOOLS_DIR;
  } else {
    process.env.AEGIS_TOOLS_DIR = originalToolsDir;
  }
});

describe("getToolStatus", () => {
  test("returns installed when provisioned binary matches expected version", async () => {
    const platformSpy = spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const toolPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(toolPath);

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[], _opts?: any) => {
      const command = cmd.join(" ");
      if (command === `${toolPath} --version`) {
        return makeProcess({ exitCode: 0, stdout: "Version: 0.77.0\n" });
      }

      throw new Error(`Unexpected spawn: ${command}`);
    });

    const info = await getToolStatus("trivy");

    expect(platformSpy).toHaveBeenCalledTimes(1);
    expect(info).toEqual({
      name: "trivy",
      state: "installed",
      version: "0.77.0",
      path: toolPath,
      source: "provisioned",
    });
  });

  test("returns system when provisioned binary is missing and tool exists on PATH", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[], _opts?: any) => {
      const command = cmd.join(" ");
      if (command === "which trivy") {
        return makeProcess({ exitCode: 0, stdout: "/usr/local/bin/trivy\n" });
      }

      if (command === "/usr/local/bin/trivy --version") {
        return makeProcess({ exitCode: 0, stdout: "Version: 0.69.0\n" });
      }

      throw new Error(`Unexpected spawn: ${command}`);
    });

    const info = await getToolStatus("trivy");

    expect(info).toEqual({
      name: "trivy",
      state: "system",
      version: "0.69.0",
      path: "/usr/local/bin/trivy",
      source: "system",
    });
  });
});

describe("installTool", () => {
  test("calls downloader and returns provision result", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const downloadSpy = spyOn(downloader, "atomicDownload").mockResolvedValue({
      success: true,
      toolPath: "/tmp/aegis-tools/trivy",
    });

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[], _opts?: any) => {
      const command = cmd.join(" ");
      if (command === "/tmp/aegis-tools/trivy --version") {
        return makeProcess({ exitCode: 0, stdout: "Version: 0.77.0\n" });
      }

      throw new Error(`Unexpected spawn: ${command}`);
    });

    const result = await installTool("trivy");

    expect(downloadSpy).toHaveBeenCalledWith(
      "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz",
      `${process.env.AEGIS_TOOLS_DIR}/trivy/0.77.0/darwin-arm64/`,
      "trivy",
      "83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5",
    );
    expect(result).toEqual({ success: true, toolPath: "/tmp/aegis-tools/trivy", via: "sha256-pinned release archive (0.77.0)" });
  });
});

describe("removeTool", () => {
  test("removes the binary directory tree", async () => {
    const toolPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(toolPath);

    await removeTool("trivy");

    expect(await Bun.file(toolPath).exists()).toBe(false);
    expect(await Bun.file(join(process.env.AEGIS_TOOLS_DIR!, "trivy")).exists()).toBe(false);
  });
});

describe("listTools", () => {
  test("returns ToolInfo entries for all scanners", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    spyOn(semgrepModule, "isSemgrepAvailable").mockResolvedValue({
      available: false,
      version: "",
      path: "",
    });

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[], _opts?: any) => {
      const command = cmd.join(" ");
      if (command === "which trivy" || command === "which trufflehog" || command === "which zizmor") {
        return makeProcess({ exitCode: 1 });
      }

      throw new Error(`Unexpected spawn: ${command}`);
    });

    const tools = await listTools();

    expect(tools).toHaveLength(4);
    expect(tools.map((tool) => tool.name).sort()).toEqual(["semgrep", "trivy", "trufflehog", "zizmor"]);
    expect(tools.every((tool) => typeof tool.version === "string")).toBe(true);
  });
});

describe("resolveToolPath", () => {
  test("prefers provisioned path then PATH and finally null", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const whichSpy = spyOn(Bun, "which") as any;

    const provisionedPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(provisionedPath);
    expect(resolveToolPath("trivy")).toBe(provisionedPath);

    await rm(join(process.env.AEGIS_TOOLS_DIR!, "trivy"), { recursive: true, force: true });

    whichSpy.mockReturnValueOnce("/usr/local/bin/trivy");
    expect(resolveToolPath("trivy")).toBe("/usr/local/bin/trivy");

    whichSpy.mockReturnValueOnce(null);
    expect(resolveToolPath("trivy")).toBeNull();
  });
});

describe("ensureLatest", () => {
  test("skips install when tool version matches manifest", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const provisionedPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(provisionedPath);

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      if (cmd[1] === "--version") {
        return makeProcess({ exitCode: 0, stdout: "0.77.0" });
      }
      throw new Error(`Unexpected spawn: ${cmd}`);
    });

    const downloadSpy = spyOn(downloader, "atomicDownload");

    await ensureLatest("trivy");

    expect(downloadSpy).not.toHaveBeenCalled();
  });

  test("triggers install when tool is outdated", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const provisionedPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(provisionedPath);

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      if (cmd[1] === "--version") {
        return makeProcess({ exitCode: 0, stdout: "0.69.0" });
      }
      if (cmd[0] === "brew") {
        return makeProcess({ exitCode: 127, stderr: "command not found" });
      }
      throw new Error(`Unexpected spawn: ${cmd}`);
    });

    const downloadSpy = spyOn(downloader, "atomicDownload").mockResolvedValue({
      success: true,
      toolPath: provisionedPath,
    });

    await ensureLatest("trivy");

    expect(downloadSpy).toHaveBeenCalledTimes(1);
  });

  test("caches check per session — second call is a no-op", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const provisionedPath = join(getToolPath("trivy", "0.77.0", "darwin-arm64"), "trivy");
    await createExecutable(provisionedPath);

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      if (cmd[1] === "--version") {
        return makeProcess({ exitCode: 0, stdout: "0.77.0" });
      }
      throw new Error(`Unexpected spawn: ${cmd}`);
    });

    await ensureLatest("trivy");
    spawnSpy.mockClear();

    await ensureLatest("trivy");

    expect(spawnSpy).not.toHaveBeenCalled();
  });

  test("does not throw when install fails", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");

    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      if (cmd[0] === "which") {
        return makeProcess({ exitCode: 1, stdout: "" });
      }
      if (cmd[1] === "--version") {
        return makeProcess({ exitCode: 1, stdout: "" });
      }
      if (cmd[0] === "brew") {
        return makeProcess({ exitCode: 127, stderr: "command not found" });
      }
      throw new Error(`Unexpected spawn: ${cmd}`);
    });

    spyOn(downloader, "atomicDownload").mockRejectedValue(new Error("network error"));

    await expect(ensureLatest("trivy")).resolves.toBeUndefined();
  });
});

describe("installTool provisioning chain", () => {
  test("installs the sha256-pinned archive even when brew is available", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("darwin-arm64");
    const whichSpy = spyOn(Bun, "which") as any;
    whichSpy.mockReturnValue("/opt/homebrew/bin/brew");

    const spawned: string[] = [];
    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      spawned.push(cmd.join(" "));
      if (cmd[0] === "brew") {
        return makeProcess({ exitCode: 0, stdout: "Homebrew 4.0.0" });
      }
      if (cmd[1] === "--version") {
        return makeProcess({ exitCode: 0, stdout: "0.77.0" });
      }
      throw new Error(`Unexpected spawn: ${cmd.join(" ")}`);
    });

    const downloadSpy = spyOn(downloader, "atomicDownload").mockResolvedValue({
      success: true,
      toolPath: "/tmp/aegis-tools/trivy",
    });

    const result = await installTool("trivy");

    expect(result.success).toBe(true);
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    const [url, , , sha256] = downloadSpy.mock.calls[0] as unknown as [string, string, string, string];
    expect(url).toContain("trivy_0.77.0_macOS-ARM64.tar.gz");
    expect(sha256).toBe("83a0ed9b360e31c07b9bdfed3dadea01136f83fbe3b7f6f57112b2aa033783c5");
    expect(spawned.some((c) => c.startsWith("brew"))).toBe(false);
  });

  test("a failed pinned download is reported with an unpinned brew hint, not silently replaced by brew", async () => {
    spyOn(platform, "detectPlatform").mockReturnValue("linux-x64");
    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      throw new Error(`Unexpected spawn: ${cmd.join(" ")}`);
    });
    spyOn(downloader, "atomicDownload").mockResolvedValue({ success: false, toolPath: "", error: "sha256 mismatch" });

    const result = await installTool("trufflehog");

    expect(result.success).toBe(false);
    expect(result.error).toContain("sha256 mismatch");
    expect(result.error).toContain("pinned trufflehog 3.100.2");
  });

  test("semgrep goes to the pipx/uv provisioner at the pin, never brew", async () => {
    const spawnSpy = spyOn(Bun, "spawn") as any;
    spawnSpy.mockImplementation((cmd: string[]) => {
      throw new Error(`Unexpected spawn: ${cmd.join(" ")}`);
    });
    const provision = spyOn(semgrepModule, "provisionSemgrep").mockResolvedValue({
      success: true,
      toolPath: "/usr/local/bin/semgrep",
    });

    const result = await installTool("semgrep");

    expect(result.success).toBe(true);
    expect(provision).toHaveBeenCalledWith("1.190.0");
  });

  test("zizmor is provisioned at its manifest pin with pipx/uv", async () => {
    const provision = spyOn(pythonTool, "provisionPythonTool").mockResolvedValue({
      success: true,
      toolPath: "/home/u/.local/bin/zizmor",
    });

    const result = await installTool("zizmor");

    expect(result.success).toBe(true);
    expect(provision).toHaveBeenCalledWith("zizmor", "1.33.1");
  });

  test("--ci fails when the resolved tool is not at the pin", async () => {
    spyOn(semgrepModule, "provisionSemgrep").mockResolvedValue({ success: true, toolPath: "/usr/bin/semgrep" });
    spyOn(semgrepModule, "isSemgrepAvailable").mockResolvedValue({ available: true, version: "1.100.0", path: "/usr/bin/semgrep" });

    const relaxed = await installTool("semgrep");
    expect(relaxed.success).toBe(true);

    const strict = await installTool("semgrep", { ci: true });
    expect(strict.success).toBe(false);
    expect(strict.error).toContain("not the pinned 1.190.0");
  });

  test("--ci passes when the resolved tool is at the pin", async () => {
    spyOn(semgrepModule, "provisionSemgrep").mockResolvedValue({ success: true, toolPath: "/usr/bin/semgrep" });
    spyOn(semgrepModule, "isSemgrepAvailable").mockResolvedValue({ available: true, version: "1.190.0", path: "/usr/bin/semgrep" });

    expect((await installTool("semgrep", { ci: true })).success).toBe(true);
  });
});

describe("auto-update policy", () => {
  const original = process.env.AEGIS_TOOLS_AUTO_UPDATE;

  afterEach(() => {
    if (original === undefined) delete process.env.AEGIS_TOOLS_AUTO_UPDATE;
    else process.env.AEGIS_TOOLS_AUTO_UPDATE = original;
  });

  test("is OFF unless AEGIS_TOOLS_AUTO_UPDATE=1", () => {
    delete process.env.AEGIS_TOOLS_AUTO_UPDATE;
    expect(manager._readAutoUpdatePolicy()).toBe(false);
    for (const value of ["0", "true", "yes", "", " 1"]) {
      process.env.AEGIS_TOOLS_AUTO_UPDATE = value;
      expect(manager._readAutoUpdatePolicy()).toBe(false);
    }
    process.env.AEGIS_TOOLS_AUTO_UPDATE = "1";
    expect(manager._readAutoUpdatePolicy()).toBe(true);
  });

  test("ensureLatest never checks or installs when the variable is unset", async () => {
    manager._setAutoUpdateOverride(undefined); // use the real environment read
    delete process.env.AEGIS_TOOLS_AUTO_UPDATE;
    const spawnSpy = spyOn(Bun, "spawn") as any;
    const downloadSpy = spyOn(downloader, "atomicDownload");

    await ensureLatest("trivy");
    await ensureLatest("semgrep");

    expect(spawnSpy).not.toHaveBeenCalled();
    expect(downloadSpy).not.toHaveBeenCalled();
  });

  test("ensureLatest does check when AEGIS_TOOLS_AUTO_UPDATE=1", async () => {
    manager._setAutoUpdateOverride(undefined);
    process.env.AEGIS_TOOLS_AUTO_UPDATE = "1";
    const status = spyOn(semgrepModule, "isSemgrepAvailable").mockResolvedValue({ available: true, version: "1.190.0", path: "/x/semgrep" });

    await ensureLatest("semgrep");

    expect(status).toHaveBeenCalled();
  });
});

describe("copies left behind by an older Aegis version", () => {
  const PIN = "0.77.0";
  const versionScript = (version: string) => `#!/bin/sh\necho "Version: ${version}"\n`;
  const copyPath = (version: string) => join(getToolPath("trivy", version, platform.detectPlatform()), "trivy");
  const versionDir = (version: string) => join(process.env.AEGIS_TOOLS_DIR!, "trivy", version);
  const addCopy = (version: string) => createExecutable(copyPath(version), versionScript(version));

  /** A download that puts a working pinned binary in place, without the network. */
  function mockDownload(reportedVersion = PIN) {
    return spyOn(downloader, "atomicDownload").mockImplementation(async (_url, destDir, binaryName) => {
      const toolPath = join(destDir, binaryName);
      await createExecutable(toolPath, versionScript(reportedVersion));
      return { success: true, toolPath };
    });
  }

  test("status is outdated, with the version from the folder name, and the old binary is not run", async () => {
    const marker = join(process.env.AEGIS_TOOLS_DIR!, "ran");
    await createExecutable(copyPath("0.70.0"), `#!/bin/sh\ntouch "${marker}"\n`);

    expect(await getToolStatus("trivy")).toEqual({
      name: "trivy", state: "outdated", version: "0.70.0", path: copyPath("0.70.0"), source: "provisioned",
    });
    expect(await Bun.file(marker).exists()).toBe(false);
  });

  test("an old copy is never the one a scan runs", async () => {
    await addCopy("0.70.0");
    const which = spyOn(Bun, "which") as any;
    which.mockReturnValue(null);
    expect(resolveToolPath("trivy")).toBeNull();
  });

  test("lists only older version folders that hold the binary, newest first", async () => {
    await Promise.all(["0.9.0", "0.70.0", PIN, "0.99.0", "not-a-version"].map(addCopy));
    await mkdir(versionDir("0.60.0"), { recursive: true });
    expect(findOlderCopies("trivy").map((c) => c.version)).toEqual(["0.70.0", "0.9.0"]);
    expect(findOlderCopies("semgrep")).toEqual([]);
  });

  test("behindPin compares what the scan used with the pin", async () => {
    expect(behindPin("trivy", null)).toBeUndefined();
    await addCopy("0.70.0");
    const behind = { installed: "0.70.0", required: PIN };
    expect(behindPin("trivy", null)).toEqual(behind);
    expect(behindPin("trivy", "/usr/bin/trivy", "0.60.0")).toEqual(behind);
    expect(behindPin("trivy", "/usr/bin/trivy", PIN)).toBeUndefined();
    await addCopy(PIN);
    expect(behindPin("trivy", copyPath(PIN), "unknown")).toBeUndefined();

    const semgrep = join(process.env.AEGIS_TOOLS_DIR!, "python", "bin", "semgrep");
    expect(behindPin("semgrep", semgrep, "1.158.0")).toEqual({ installed: "1.158.0", required: "1.190.0" });
    expect(behindPin("semgrep", semgrep, "1.190.0")).toBeUndefined();
    expect(behindPin("semgrep", semgrep, "unknown")).toBeUndefined();
    expect(behindPin("semgrep", "/usr/bin/semgrep", "1.158.0")).toBeUndefined();
  });

  test("a verified install removes older copies and nothing else", async () => {
    await Promise.all(["0.60.0", "0.70.0", "0.99.0", "not-a-version"].map(addCopy));
    const other = join(process.env.AEGIS_TOOLS_DIR!, "trufflehog", "3.0.0", "keep");
    await createExecutable(other);
    mockDownload();

    const result = await installTool("trivy");

    expect(result.success).toBe(true);
    expect(result.olderCopies).toEqual({ removed: ["0.70.0", "0.60.0"], kept: [] });
    expect(findOlderCopies("trivy")).toEqual([]);
    for (const version of [PIN, "0.99.0", "not-a-version"]) expect(await Bun.file(copyPath(version)).exists()).toBe(true);
    expect(await Bun.file(other).exists()).toBe(true);
  });

  test("a failed or unverified install keeps older copies", async () => {
    await addCopy("0.70.0");
    const download = spyOn(downloader, "atomicDownload").mockResolvedValue({ success: false, toolPath: "", error: "SHA256 mismatch" });
    expect((await installTool("trivy")).success).toBe(false);
    expect(await Bun.file(copyPath("0.70.0")).exists()).toBe(true);
    download.mockRestore();

    mockDownload("0.76.0");
    expect((await installTool("trivy")).olderCopies).toBeUndefined();
    expect((await installTool("trivy", { ci: true })).success).toBe(false);
    expect(await Bun.file(copyPath("0.70.0")).exists()).toBe(true);
  });

  test("symlinked folders are never followed or removed", async () => {
    const outside = await mkdtemp(join(tmpdir(), "aegis-outside-"));
    try {
      const realCopy = join(outside, platform.detectPlatform(), "trivy");
      await createExecutable(realCopy, versionScript("0.70.0"));
      await mkdir(join(process.env.AEGIS_TOOLS_DIR!, "trivy"), { recursive: true });
      await symlink(outside, versionDir("0.70.0"));
      mockDownload();

      expect((await installTool("trivy")).olderCopies).toBeUndefined();
      expect(await Bun.file(realCopy).exists()).toBe(true);
    } finally {
      await rm(outside, { recursive: true, force: true });
    }
  });

  test("a symlinked tool directory keeps its older copies", async () => {
    await addCopy("0.70.0");
    const real = process.env.AEGIS_TOOLS_DIR!;
    const link = `${real}-link`;
    await symlink(real, link);
    try {
      process.env.AEGIS_TOOLS_DIR = `${link}/`;
      mockDownload();
      const result = await installTool("trivy");
      expect(result.success).toBe(true);
      expect(result.olderCopies).toEqual({ removed: [], kept: [{ version: "0.70.0", reason: "the tool directory is a symlink" }] });
    } finally {
      process.env.AEGIS_TOOLS_DIR = real;
      await rm(link);
    }
    expect(await Bun.file(copyPath("0.70.0")).exists()).toBe(true);
  });

  test("a copy that is running stays until the next install", async () => {
    await createExecutable(copyPath("0.70.0"), "#!/bin/sh\necho started\nwhile :; do sleep 0.1; done\n");
    const running = Bun.spawn([copyPath("0.70.0")], { stdout: "pipe" });
    mockDownload();
    try {
      await running.stdout.getReader().read();
      const first = await installTool("trivy");
      expect(first.success).toBe(true);
      expect(first.olderCopies?.removed).toEqual([]);
      expect(first.olderCopies?.kept[0]?.reason).toContain("running scan");
      expect(await Bun.file(copyPath("0.70.0")).exists()).toBe(true);
    } finally {
      running.kill("SIGKILL");
      await running.exited;
    }
    expect((await installTool("trivy")).olderCopies).toEqual({ removed: ["0.70.0"], kept: [] });
  });
});
