#!/usr/bin/env bun

import { c, icon, printHeader, println } from "../lib/ui.ts";

const HELP_TEXT = [
  `  ${c.bold("Usage")}`,
  `    ${c.cyan("aegis")} ${c.dim("<command> [flags]")}`,
  "",
  `  ${c.bold("Commands")}`,
  `    ${c.cyan("scan")}     ${c.dim("Run the scanners on a directory or git URL and catalog the report (never blocks)")}`,
  `    ${c.cyan("check")}    ${c.dim("Experimental: check only staged Git content with built-in rules")}`,
  `    ${c.cyan("hook")}     ${c.dim("Experimental: opt in to the staged pre-commit check")}`,
  `    ${c.cyan("report")}   ${c.dim("Render a catalogued scan as html, md, sarif or json")}`,
  `    ${c.cyan("history")}  ${c.dim("List private saved scan references")}`,
  `    ${c.cyan("compare")}  ${c.dim("Inspect a timeline of selected saved scans")}`,
  `    ${c.cyan("review")}   ${c.dim("Inspect provenance, prioritize findings, or draft a private note")}`,
  `    ${c.cyan("tools")}    ${c.dim("Install (at pinned versions), show the status of, or remove scanner tools")}`,
  `    ${c.cyan("help")}     ${c.dim("Show this help, or aegis help <command> for one command")}`,
  "",
  `  ${c.bold("Flags")}`,
  `    ${c.cyan("--version, -V")}  ${c.dim("Print the Aegis version and the commit it was built from")}`,
  `    ${c.cyan("--help, -h")}     ${c.dim("Show this help")}`,
  "",
  `  ${c.dim("Run aegis <command> --help for that command's flags.")}`,
  `  ${c.dim("Every --flag <value> also accepts --flag=<value>.")}`,
].join("\n");

const SCAN_HELP_TEXT = [
  `  ${c.bold("Usage")}`,
  `    ${c.cyan("aegis scan")} ${c.dim("[path|git-url] [options]")}`,
  "",
  `  ${c.bold("Target")}`,
  `    ${c.cyan("--target, -t <path|git-url>")}  ${c.dim("Target to scan (default: current directory)")}`,
  `    ${c.cyan("--branch <name>")}              ${c.dim("Git branch to check out (git URLs only)")}`,
  `    ${c.cyan("--subpath <dir>")}              ${c.dim("Limit scan to a subdirectory within the target")}`,
  `    ${c.cyan("--allow-untrusted")}            ${c.dim("Allow scanning untrusted git URLs (shallow clone to tmp)")}`,
  `    ${c.cyan("--max-repo-size-mb <N>")}       ${c.dim("Max size for cloned repos in MB (default: 2048)")}`,
  `    ${c.cyan("--diff[=<ref>]")}               ${c.dim("Scan only files changed vs <ref> (default: merge-base with the default branch), plus uncommitted and untracked files")}`,
  "",
  `  ${c.bold("Scanners")}`,
  `    ${c.cyan("--scanners <a,b>")}             ${c.dim("Run only these tools/built-in families")}`,
  `    ${c.cyan("--scanner-disable <a,b>")}      ${c.dim("Do not run these tools/built-in families")}`,
  `    ${c.cyan("--scanner-enable-all")}         ${c.dim("Override enabled:false in aegis-rules.json")}`,
  `    ${c.cyan("--timeout <seconds>")}          ${c.dim("Per-tool timeout (default: semgrep 120, trivy 60, trufflehog 90, zizmor 60; max 86400)")}`,
  `    ${c.cyan("--ignore-target-config")}       ${c.dim("Ignore the target's aegis-rules.json, .aegisignore and .gitignore (always ignored for git URLs)")}`,
  `    ${c.cyan("--verify-secrets")}             ${c.dim("Opt in: let TruffleHog check candidate secrets with their providers (off by default)")}`,
  `    ${c.cyan("--strict-tools")}               ${c.dim("Exit 3 if any tool timed out or crashed")}`,
  "",
  `  ${c.bold("Output")}`,
  `    ${c.cyan("--out, -o <file>")}             ${c.dim("Also write a report (mode 0600); format from extension: .html .md .sarif .json")}`,
  `    ${c.cyan("--no-catalog")}                 ${c.dim("Skip saving the run to the ~/.aegis catalog")}`,
  `    ${c.cyan("--json")}                       ${c.dim("Print the aegis/v2 report JSON to stdout")}`,
  `    ${c.cyan("--summary")}                    ${c.dim("Print a short JSON summary (counts, tool status, catalog path) to stdout")}`,
  `    ${c.cyan("--help, -h")}                   ${c.dim("Show this help")}`,
  "",
  `  ${c.bold("Names")} ${c.dim("semgrep, trivy, trufflehog, zizmor, gitleaks, njsscan, custom-patterns, gitleaks-replacement, path-traversal, hardcoded-ip, weak-crypto, network-exposure, agent-config")}`,
  `  ${c.bold("Exit")}  ${c.dim("0 scan ran (whatever it found) · 2 usage error · 3 could not run, or a tool failed with --strict-tools · 130/143 interrupted")}`,
].join("\n");

/** Prints one command's help (with the banner) and returns its exit code. */
async function printCommandHelp(command: string): Promise<number> {
  switch (command) {
    case "hook": {
      const { HOOK_HELP } = await import("./hook.ts");
      println(HOOK_HELP);
      return 0;
    }
    case "check": {
      const { CHECK_HELP } = await import("./check.ts");
      println(CHECK_HELP);
      return 0;
    }
    case "review": {
      const { REVIEW_HELP } = await import("./review.ts");
      println(REVIEW_HELP);
      return 0;
    }
    case "history":
    case "compare": {
      const { HISTORY_HELP, COMPARE_HELP } = await import("./history.ts");
      println(command === "history" ? HISTORY_HELP : COMPARE_HELP);
      return 0;
    }
    case "scan":
      printHeader();
      println(SCAN_HELP_TEXT);
      println();
      return 0;
    case "report": {
      const { REPORT_HELP_TEXT } = await import("./report.ts");
      printHeader();
      println(REPORT_HELP_TEXT);
      println();
      return 0;
    }
    case "tools": {
      const { TOOLS_USAGE } = await import("./tools.ts");
      printHeader();
      println(TOOLS_USAGE);
      println();
      return 0;
    }
    default:
      process.stderr.write(`  ${icon.fail} Unknown command: ${c.bold(command)}\n`);
      process.stderr.write(`  Run ${c.cyan("aegis help")} for usage.\n`);
      return 2;
  }
}

const wantsHelp = (args: string[]) => args.includes("--help") || args.includes("-h");

async function main(): Promise<number> {
  const [rawCommand, ...args] = Bun.argv.slice(2);
  const command = rawCommand ?? "help";

  switch (command) {
    case "--version":
    case "-V":
    case "version": {
      const { getPackageVersion } = await import("./scan.ts");
      const { versionLine } = await import("../lib/build-info.ts");
      println(await versionLine(await getPackageVersion()));
      return 0;
    }
    case "help":
    case "--help":
    case "-h":
      if (args[0] !== undefined) return await printCommandHelp(args[0]);
      printHeader();
      println(HELP_TEXT);
      println();
      return 0;
    case "tools": {
      const [subcommand, ...toolArgs] = args;
      if (subcommand === "help" || wantsHelp(args)) return await printCommandHelp("tools");
      const { runToolsCommand } = await import("./tools.ts");
      return await runToolsCommand(subcommand ?? "status", toolArgs);
    }
    case "report": {
      if (wantsHelp(args)) return await printCommandHelp("report");
      const { runReport, parseReportFlags } = await import("./report.ts");
      return await runReport(parseReportFlags(args));
    }
    case "history":
    case "compare": {
      if (wantsHelp(args)) return await printCommandHelp(command);
      const { runHistory, runCompare } = await import("./history.ts");
      return await (command === "history" ? runHistory(args) : runCompare(args));
    }
    case "review": {
      if (wantsHelp(args)) return await printCommandHelp("review");
      const { runReview } = await import("./review.ts");
      return await runReview(args);
    }
    case "hook": {
      if (wantsHelp(args)) return await printCommandHelp("hook");
      const { runHook } = await import("./hook.ts");
      return await runHook(args);
    }
    case "check": {
      if (wantsHelp(args)) return await printCommandHelp("check");
      const { runCheck } = await import("./check.ts");
      return await runCheck(args);
    }
    case "scan": {
      if (wantsHelp(args)) return await printCommandHelp("scan");
      const { runScan, parseScanFlags } = await import("./scan.ts");
      return await runScan(parseScanFlags(args));
    }
    default:
      process.stderr.write(`  ${icon.fail} Unknown command: ${c.bold(command)}\n`);
      process.stderr.write(`  Run ${c.cyan("aegis help")} for usage.\n`);
      return 2;
  }
}

try {
  const exitCode = await main();
  process.exit(exitCode);
} catch (error) {
  process.stderr.write(`${error instanceof Error ? error.message : String(error)}\n`);
  process.exit(1);
}
