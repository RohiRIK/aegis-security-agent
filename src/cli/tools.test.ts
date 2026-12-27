import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";

import * as manager from "../lib/provisioner/manager.ts";
import type { ProvisionResult, ToolInfo } from "../lib/provisioner/types.ts";
import { parseToolsFlags, runToolsCommand, runToolsInstall, runToolsRemove, runToolsStatus } from "./tools.ts";

let installSpy: ReturnType<typeof spyOn>;
let removeSpy: ReturnType<typeof spyOn>;
let listSpy: ReturnType<typeof spyOn>;
let statusSpy: ReturnType<typeof spyOn>;

beforeEach(() => {
  installSpy = spyOn(manager, "installTool").mockImplementation(
    async (_scanner: string, _opts?: { ci?: boolean }): Promise<ProvisionResult> => ({
      success: true,
      toolPath: `/mock/bin/${_scanner}`,
    }),
  );

  statusSpy = spyOn(manager, "getToolStatus").mockImplementation(
    async (name: string): Promise<ToolInfo> => ({ name: name as never, state: "installed", version: "1", path: `/mock/bin/${name}`, source: "provisioned" }),
  );

  removeSpy = spyOn(manager, "removeTool").mockImplementation(async (_scanner: string): Promise<void> => {});

  listSpy = spyOn(manager, "listTools").mockImplementation(
    async (): Promise<ToolInfo[]> => [
      { name: "trivy", state: "installed", version: "0.50.0", path: "/mock/bin/trivy", source: "provisioned" },
      { name: "trufflehog", state: "not_installed", version: "", path: "", source: "none" },
      { name: "semgrep", state: "system", version: "1.60.0", path: "/usr/bin/semgrep", source: "system" },
    ],
  );
});

afterEach(() => {
  installSpy.mockRestore();
  removeSpy.mockRestore();
  listSpy.mockRestore();
  statusSpy.mockRestore();
});

function captureOutput(fn: () => Promise<number>): Promise<{ code: number; output: string }> {
  let captured = "";
  const spy = spyOn(process.stdout, "write").mockImplementation((chunk: unknown) => {
    captured += String(chunk);
    return true;
  });
  return fn().then((code) => {
    spy.mockRestore();
    return { code, output: captured };
  });
}

describe("parseToolsFlags", () => {
  test("returns defaults when no args", () => {
    const flags = parseToolsFlags([]);
    expect(flags.tool).toBeUndefined();
    expect(flags.all).toBe(false);
    expect(flags.ci).toBe(false);
  });

  test("parses --tool=trivy", () => {
    const flags = parseToolsFlags(["--tool=trivy"]);
    expect(flags.tool).toBe("trivy");
  });

  test("parses --tool=trufflehog", () => {
    const flags = parseToolsFlags(["--tool=trufflehog"]);
    expect(flags.tool).toBe("trufflehog");
  });

  test("parses --tool=semgrep", () => {
    const flags = parseToolsFlags(["--tool=semgrep"]);
    expect(flags.tool).toBe("semgrep");
  });

  test("parses --all flag", () => {
    const flags = parseToolsFlags(["--all"]);
    expect(flags.all).toBe(true);
  });

  test("parses --ci flag", () => {
    const flags = parseToolsFlags(["--ci"]);
    expect(flags.ci).toBe(true);
  });

  test("parses combined flags", () => {
    const flags = parseToolsFlags(["--tool=trivy", "--ci"]);
    expect(flags.tool).toBe("trivy");
    expect(flags.ci).toBe(true);
    expect(flags.all).toBe(false);
  });
});

describe("runToolsInstall", () => {
  test("with --tool=trivy calls installTool('trivy') and returns 0", async () => {
    const { code } = await captureOutput(() =>
      runToolsInstall({ tool: "trivy", all: false, ci: false }),
    );
    expect(installSpy).toHaveBeenCalledTimes(1);
    expect(installSpy).toHaveBeenCalledWith("trivy", { ci: false });
    expect(code).toBe(0);
  });

  test("with --all calls installTool for all four tools, zizmor included", async () => {
    const { code } = await captureOutput(() =>
      runToolsInstall({ tool: undefined, all: true, ci: false }),
    );
    expect(installSpy).toHaveBeenCalledTimes(4);
    expect(installSpy.mock.calls.map((c: unknown[]) => c[0])).toEqual(["trivy", "trufflehog", "semgrep", "zizmor"]);
    expect(code).toBe(0);
  });

  test("with no tool and no --all installs every tool (bare `aegis tools install`)", async () => {
    const { code } = await captureOutput(() => runToolsCommand("install", []));
    expect(code).toBe(0);
    expect(installSpy.mock.calls.map((c: unknown[]) => c[0])).toEqual(["trivy", "trufflehog", "semgrep", "zizmor"]);
  });

  test("warns (without failing) when a tool is not at its pin, outside --ci", async () => {
    statusSpy.mockImplementation(async (name: string) => ({ name, state: "outdated", version: "0.1", path: "/x", source: "system" }));
    const { code, output } = await captureOutput(() => runToolsInstall({ tool: "semgrep", all: false, ci: false }));
    expect(code).toBe(0);
    expect(output).toContain("not the pinned version");
  });

  test("says which older copies were removed or kept", async () => {
    installSpy.mockImplementationOnce(async () => ({
      success: true,
      toolPath: "/mock/bin/trivy",
      olderCopies: { removed: ["0.60.0"], kept: [{ version: "0.70.0", reason: "in use" }] },
    }));
    const { code, output } = await captureOutput(() => runToolsInstall({ tool: "trivy", all: false, ci: false }));
    expect(code).toBe(0);
    expect(output).toContain("removed older trivy: 0.60.0");
    expect(output).toContain("kept older trivy 0.70.0: in use");
  });

  test("returns 1 when installTool fails", async () => {
    installSpy.mockImplementationOnce(async () => ({
      success: false,
      toolPath: "",
      error: "download failed",
    }));
    const { code } = await captureOutput(() =>
      runToolsInstall({ tool: "trivy", all: false, ci: false }),
    );
    expect(code).toBe(1);
  });

  test("passes ci flag to installTool", async () => {
    await captureOutput(() => runToolsInstall({ tool: "trivy", all: false, ci: true }));
    expect(installSpy).toHaveBeenCalledWith("trivy", { ci: true });
  });
});

describe("runToolsStatus", () => {
  test("calls listTools and returns 0", async () => {
    const { code } = await captureOutput(() =>
      runToolsStatus({ tool: undefined, all: false, ci: false }),
    );
    expect(listSpy).toHaveBeenCalledTimes(1);
    expect(code).toBe(0);
  });

  test("output contains tool names", async () => {
    const { output } = await captureOutput(() =>
      runToolsStatus({ tool: undefined, all: false, ci: false }),
    );
    expect(output).toContain("trivy");
    expect(output).toContain("trufflehog");
    expect(output).toContain("semgrep");
  });

  test("output contains state information", async () => {
    const { output } = await captureOutput(() =>
      runToolsStatus({ tool: undefined, all: false, ci: false }),
    );
    expect(output).toContain("installed");
  });

  test("output contains version", async () => {
    const { output } = await captureOutput(() =>
      runToolsStatus({ tool: undefined, all: false, ci: false }),
    );
    expect(output).toContain("0.50.0");
  });

  test("columns line up once colour codes are ignored", async () => {
    const { output } = await captureOutput(() =>
      runToolsStatus({ tool: undefined, all: false, ci: false }),
    );
    const plain = output.replace(/\x1b\[[0-9;]*m/g, "");
    const lines = plain.split("\n");
    const header = lines.find((l) => l.includes("Tool") && l.includes("State"))!;
    const stateCol = header.indexOf("State");
    const versionCol = header.indexOf("Version");
    const pathCol = header.indexOf("Path");
    for (const name of ["trivy", "trufflehog", "semgrep"]) {
      const row = lines.find((l) => l.trimStart().startsWith(name))!;
      expect(row.slice(stateCol, versionCol).trim()).not.toBe("");
      expect(row.slice(versionCol, pathCol).trim().length).toBeLessThanOrEqual(7);
      expect(row[stateCol - 1]).toBe(" ");
      expect(row[versionCol - 1]).toBe(" ");
      expect(row[pathCol - 1]).toBe(" ");
    }
    const trivy = lines.find((l) => l.trimStart().startsWith("trivy"))!;
    expect(trivy.slice(stateCol, versionCol).trim()).toBe("installed");
    expect(trivy.slice(versionCol, pathCol).trim()).toBe("0.50.0");
    expect(trivy.slice(pathCol)).toContain("/mock/bin/trivy");
  });
});

describe("runToolsRemove", () => {
  test("with --tool=trivy calls removeTool('trivy') and returns 0", async () => {
    const { code } = await captureOutput(() =>
      runToolsRemove({ tool: "trivy", all: false, ci: false }),
    );
    expect(removeSpy).toHaveBeenCalledTimes(1);
    expect(removeSpy).toHaveBeenCalledWith("trivy");
    expect(code).toBe(0);
  });

  test("without --tool flag shows error and returns 2 (usage)", async () => {
    const stderrSpy = spyOn(process.stderr, "write").mockImplementation(() => true);
    const code = await runToolsRemove({ tool: undefined, all: false, ci: false });
    stderrSpy.mockRestore();
    expect(code).toBe(2);
  });
});

describe("runToolsCommand", () => {
  test("dispatches 'install' subcommand", async () => {
    const stderrSpy = spyOn(process.stderr, "write").mockImplementation(() => true);
    await runToolsCommand("install", []);
    stderrSpy.mockRestore();
  });

  test("dispatches 'status' subcommand and returns 0", async () => {
    const { code } = await captureOutput(() => runToolsCommand("status", []));
    expect(listSpy).toHaveBeenCalledTimes(1);
    expect(code).toBe(0);
  });

  test("dispatches 'remove' subcommand with no tool returns 2 (usage)", async () => {
    const stderrSpy = spyOn(process.stderr, "write").mockImplementation(() => true);
    const code = await runToolsCommand("remove", []);
    stderrSpy.mockRestore();
    expect(code).toBe(2);
  });

  test("unknown subcommand, tool or flag shows usage and returns 2", async () => {
    const stderrSpy = spyOn(process.stderr, "write").mockImplementation(() => true);
    expect(await runToolsCommand("unknown-cmd", [])).toBe(2);
    expect(await runToolsCommand("install", ["gitleaks"])).toBe(2);
    expect(await runToolsCommand("install", ["--bogus"])).toBe(2);
    stderrSpy.mockRestore();
    expect(installSpy).not.toHaveBeenCalled();
  });

  test("accepts a bare tool name and --tool <name>", () => {
    expect(parseToolsFlags(["zizmor"]).tool).toBe("zizmor");
    expect(parseToolsFlags(["--tool", "trivy"]).tool).toBe("trivy");
  });

  test("--help prints usage and returns 0", async () => {
    const { code, output } = await captureOutput(() => runToolsCommand("install", ["--help"]));
    expect(code).toBe(0);
    expect(output).toContain("no tool = all tools");
  });
});
