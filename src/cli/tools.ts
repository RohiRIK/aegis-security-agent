import { c, icon, printHeader, println } from "../lib/ui.ts";
import * as manager from "../lib/provisioner/manager.ts";
import type { ScannerName, ToolInfo } from "../lib/provisioner/types.ts";
import { USAGE_EXIT_CODE } from "../core/severity.ts";

/** Every tool `aegis tools` provisions, at its `scanners-manifest.json` pin. */
export const ALL_SCANNERS: ScannerName[] = ["trivy", "trufflehog", "semgrep", "zizmor"];

export type ToolsFlags = {
  tool?: ScannerName;
  all: boolean;
  ci: boolean;
  help?: boolean;
  usageErrors?: string[];
};

function isScannerName(value: string): value is ScannerName {
  return (ALL_SCANNERS as string[]).includes(value);
}

/**
 * Accepts `--tool=<name>`, `--tool <name>` or a bare `<name>`, plus `--all`,
 * `--ci` and `--help`. An unknown tool or flag is a usage error.
 */
export function parseToolsFlags(args: string[]): ToolsFlags {
  let tool: ScannerName | undefined;
  let all = false;
  let ci = false;
  let help = false;
  const usageErrors: string[] = [];

  const setTool = (value: string | undefined, from: string) => {
    if (value === undefined || value.length === 0) {
      usageErrors.push(`${from} needs a tool name`);
    } else if (!isScannerName(value)) {
      usageErrors.push(`Unknown tool "${value}" (known: ${ALL_SCANNERS.join(", ")})`);
    } else {
      tool = value;
    }
  };

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg.startsWith("--tool=")) setTool(arg.slice("--tool=".length), "--tool");
    else if (arg === "--tool") setTool(args[++i], "--tool");
    else if (arg === "--all") all = true;
    else if (arg === "--ci") ci = true;
    else if (arg === "--help" || arg === "-h") help = true;
    else if (arg.startsWith("-")) usageErrors.push(`Unknown flag: ${arg}`);
    else setTool(arg, "tool");
  }
  return { tool, all, ci, help, usageErrors };
}

function stateColor(info: ToolInfo, text: string = info.state): string {
  switch (info.state) {
    case "installed": return c.green(text);
    case "system": return c.cyan(text);
    case "outdated": return c.yellow(text);
    default: return c.dim(text);
  }
}

/** Column widths of `aegis tools status`, matching the header row. */
export const STATUS_COLUMNS = { name: 18, state: 15, version: 13 } as const;

/**
 * One `tools status` row. Pads the *plain* text before colouring it: padding a
 * string that already holds ANSI escapes counts the escapes as width, which is
 * what ran the State and Version columns together (`installed0.70.0`).
 */
export function formatToolRow(info: ToolInfo): string {
  const name = info.name.padEnd(STATUS_COLUMNS.name);
  const state = stateColor(info, info.state.padEnd(STATUS_COLUMNS.state));
  const version = info.version ? info.version.padEnd(STATUS_COLUMNS.version) : c.dim("—".padEnd(STATUS_COLUMNS.version));
  const path = info.path ? c.dim(info.path) : c.dim("—");
  return `  ${name}${state}${version}${path}`;
}

/**
 * `aegis tools install` with no tool installs every tool (same as `--all`).
 * Binary tools come from sha256-pinned archives; Python tools via pipx/uv at
 * the pin. Homebrew is never used. With `--ci`, a tool that ends up resolving
 * to a different version than the pin is a failure instead of a warning.
 */
export async function runToolsInstall(flags: ToolsFlags): Promise<number> {
  printHeader();
  println(`  ${icon.shield}  ${c.bold("Aegis Tools Install")}\n`);

  const scanners = flags.all || !flags.tool ? ALL_SCANNERS : [flags.tool];
  let anyFailed = false;

  for (const scanner of scanners) {
    const result = await manager.installTool(scanner, { ci: flags.ci });
    if (!result.success) {
      process.stderr.write(`  ${icon.fail}  ${c.red(scanner)}  ${result.error ?? "failed"}\n`);
      anyFailed = true;
      continue;
    }
    println(`  ${icon.pass}  ${c.green(scanner)}  ${c.dim(result.toolPath)}`);
    if (!flags.ci) {
      // --ci already enforced this inside installTool.
      const status = await manager.getToolStatus(scanner).catch(() => null);
      if (status && status.state !== "installed") {
        println(
          `      ${c.yellow("warning")} ${scanner} on PATH is ${status.version || "unknown"} (${status.path || "?"}), not the pinned version. Use --ci to make this an error.`,
        );
      }
    }
  }

  println();
  return anyFailed ? 1 : 0;
}

export async function runToolsStatus(_flags: ToolsFlags): Promise<number> {
  const tools = await manager.listTools();

  printHeader();
  println(
    `  ${c.bold("Tool".padEnd(STATUS_COLUMNS.name))}${c.bold("State".padEnd(STATUS_COLUMNS.state))}${c.bold("Version".padEnd(STATUS_COLUMNS.version))}${c.bold("Path")}`,
  );
  println(c.dim("  " + "─".repeat(72)));

  for (const info of tools) println(formatToolRow(info));

  println();
  return 0;
}

export async function runToolsRemove(flags: ToolsFlags): Promise<number> {
  if (!flags.tool) {
    process.stderr.write(`  ${icon.fail} Specify the tool to remove: aegis tools remove <name>\n`);
    return USAGE_EXIT_CODE;
  }

  await manager.removeTool(flags.tool);
  println(`  ${icon.pass}  ${c.green(flags.tool)} removed`);
  return 0;
}

export const TOOLS_USAGE = [
  `  ${c.bold("Usage")}`,
  `    ${c.cyan("aegis tools")} ${c.dim("<subcommand> [tool] [flags]")}`,
  "",
  `  ${c.bold("Subcommands")}`,
  `    ${c.cyan("install [tool]")}  ${c.dim("Install at the manifest pin; no tool = all tools")}`,
  `    ${c.cyan("status")}          ${c.dim("Show state, version and path of each tool")}`,
  `    ${c.cyan("remove <tool>")}   ${c.dim("Remove a provisioned binary")}`,
  "",
  `  ${c.bold("Tools")}`,
  `    ${c.dim(ALL_SCANNERS.join(" | "))}`,
  "",
  `  ${c.bold("Flags")}`,
  `    ${c.cyan("--tool=<name>")}   ${c.dim("Same as giving the tool name")}`,
  `    ${c.cyan("--all")}           ${c.dim("Every tool (the default for install)")}`,
  `    ${c.cyan("--ci")}            ${c.dim("Fail if a tool does not resolve to its pinned version")}`,
  `    ${c.cyan("--help, -h")}      ${c.dim("Show this help")}`,
].join("\n");

export async function runToolsCommand(subcommand: string, args: string[]): Promise<number> {
  if (subcommand === "--help" || subcommand === "-h" || subcommand === "help") {
    println(TOOLS_USAGE);
    return 0;
  }
  const flags = parseToolsFlags(args);
  if (flags.help) {
    println(TOOLS_USAGE);
    return 0;
  }
  if (flags.usageErrors && flags.usageErrors.length > 0) {
    for (const e of flags.usageErrors) process.stderr.write(`  ${icon.fail} ${e}\n`);
    process.stderr.write(`${TOOLS_USAGE}\n`);
    return USAGE_EXIT_CODE;
  }
  switch (subcommand) {
    case "install": return await runToolsInstall(flags);
    case "status": return await runToolsStatus(flags);
    case "remove": return await runToolsRemove(flags);
    default:
      process.stderr.write(`  ${icon.fail} Unknown tools subcommand: ${c.bold(subcommand)}\n`);
      process.stderr.write(`${TOOLS_USAGE}\n`);
      return USAGE_EXIT_CODE;
  }
}
