#!/usr/bin/env bun

import { c, icon, printHeader, println } from "../lib/ui.ts";

const HELP_TEXT = [
  `  ${c.bold("Usage")}`,
  `    ${c.cyan("aegis")} ${c.dim("<command> [flags]")}`,
  "",
  `  ${c.bold("Commands")}`,
  `    ${c.cyan("scan")}     ${c.dim("Scan a directory or git URL → HTML/SARIF reports (findings only, never blocks)")}`,
  `    ${c.cyan("tools")}    ${c.dim("Install, check, or remove scanner binaries")}`,
  `    ${c.cyan("report")}   ${c.dim("Generate a SARIF report from an audit log")}`,
  `    ${c.cyan("status")}   ${c.dim("Show scanner tool status")}`,
  `    ${c.cyan("help")}     ${c.dim("Show this help")}`,
].join("\n");

const SCAN_HELP_TEXT = [
  `  ${c.bold("Usage")}`,
  `    ${c.cyan("aegis scan")} ${c.dim("[options]")}`,
  "",
  `  ${c.bold("Options")}`,
  `    ${c.cyan("--target, -t <path|git-url>")}  ${c.dim("Target to scan (default: current directory)")}`,
  `    ${c.cyan("--branch <name>")}              ${c.dim("Git branch to check out (git URLs only)")}`,
  `    ${c.cyan("--subpath <dir>")}              ${c.dim("Limit scan to a subdirectory within the target")}`,
  `    ${c.cyan("--allow-untrusted")}            ${c.dim("Allow scanning untrusted git URLs (shallow clone to tmp)")}`,
  `    ${c.cyan("--max-repo-size-mb <N>")}       ${c.dim("Max size for cloned repos in MB (default: 2048)")}`,
  `    ${c.cyan("--out, -o <file>")}             ${c.dim("Write the HTML report to this file")}`,
  `    ${c.cyan("--no-catalog")}                 ${c.dim("Skip saving report to the ~/.aegis catalog")}`,
  `    ${c.cyan("--json")}                       ${c.dim("Print the findings summary as JSON")}`,
  `    ${c.cyan("--help, -h")}                   ${c.dim("Show this help")}`,
].join("\n");

async function showStatus(): Promise<number> {
  printHeader();
  const { runToolsCommand } = await import("./tools.ts");
  return await runToolsCommand("status", []);
}

async function main(): Promise<number> {
  const [rawCommand, ...args] = Bun.argv.slice(2);
  const command = rawCommand ?? "help";

  switch (command) {
    case "status":
      return await showStatus();
    case "tools": {
      const { runToolsCommand } = await import("./tools.ts");
      const [subcommand, ...toolArgs] = args;
      return await runToolsCommand(subcommand ?? "status", toolArgs);
    }
    case "help":
    case "--help":
    case "-h":
      printHeader();
      println(HELP_TEXT);
      println();
      return 0;
    case "report": {
      const { runReport, parseReportFlags } = await import("./report.ts");
      return await runReport(parseReportFlags(args));
    }
    case "scan": {
      if (args.includes("--help") || args.includes("-h")) {
        printHeader();
        println(SCAN_HELP_TEXT);
        println();
        return 0;
      }
      const { runScan, parseScanFlags } = await import("./scan.ts");
      return await runScan(parseScanFlags(args));
    }
    default:
      process.stderr.write(`  ${icon.fail} Unknown command: ${c.bold(command)}\n`);
      process.stderr.write(`  Run ${c.cyan("aegis help")} for usage.\n`);
      return 1;
  }
}

try {
  const exitCode = await main();
  process.exit(exitCode);
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
