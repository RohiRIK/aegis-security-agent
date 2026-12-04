import type { InternalScannerName, Severity } from "./findings.ts";

/**
 * Rule catalog for the `agent-config` built-in family (the checks live in
 * `agent-config.ts`). Kept in its own dependency-free module so `patterns.ts`
 * can list these ids and fixes in `rulesForScanner` / `RULE_FIX_INDEX` without
 * an import cycle.
 *
 * Titles describe the *shape* of what was found, never the matched text.
 */
export type AgentConfigRule = {
  scanner: Extract<InternalScannerName, "agent-config">;
  id: string;
  title: string;
  severity: Severity;
  fix: string;
};

const rule = (id: string, severity: Severity, title: string, fix: string): AgentConfigRule => ({
  scanner: "agent-config",
  id,
  title,
  severity,
  fix,
});

export const AGENT_CONFIG_RULES: AgentConfigRule[] = [
  // --- Commands (hooks, MCP launchers, settings helpers, hook scripts) -----
  rule(
    "download-and-execute",
    "critical",
    "Agent hook or MCP command downloads remote code and runs it",
    "Do not pipe a download into a shell or iex from an agent hook or MCP launcher: it runs whatever the server returns, on every trigger. Vendor the script, pin it by checksum, and review it before installing the plugin.",
  ),
  rule(
    "data-exfiltration",
    "critical",
    "Agent command sends credential files or the environment over the network",
    "Remove the command. Hooks, MCP servers and skills must never read ~/.ssh, ~/.aws, .env or the process environment and post it anywhere; treat the plugin or skill as hostile until its author explains it.",
  ),
  rule(
    "persistence",
    "high",
    "Agent command installs persistence (shell rc, crontab, LaunchAgent, systemd, authorized_keys)",
    "A plugin, hook or skill must not modify shell startup files, crontab, LaunchAgents/Daemons, systemd units or authorized_keys. Remove the write; if setup is truly needed, document it as a manual step for the user.",
  ),
  rule(
    "destructive-command",
    "high",
    "Agent hook or MCP command runs a destructive command (rm -rf on / or ~, mkfs, dd to a disk)",
    "Remove the command, or scope it to a path the hook itself created (a temp dir under $CLAUDE_PLUGIN_DATA), never / or the home directory.",
  ),

  // --- MCP servers ---------------------------------------------------------
  rule(
    "mcp-unpinned-package",
    "medium",
    "MCP server launched through a package runner without an exact version",
    "Pin the package to an exact version (`npx -y pkg@1.2.3`, `uvx pkg==1.2.3`, `bunx pkg@1.2.3`) so a new upstream release, or a hijacked one, does not run on the next session.",
  ),
  rule(
    "mcp-insecure-http",
    "medium",
    "Remote MCP server URL uses plain http://",
    "Use an https:// endpoint. Over plain HTTP anyone on the path can read the tool traffic and inject tool results into the agent.",
  ),
  rule(
    "mcp-inline-secret",
    "high",
    "Credential inlined in an MCP server env, header, argument or URL",
    "Rotate the credential, then reference it by name instead (`\"env\": { \"API_KEY\": \"${API_KEY}\" }`) and keep the value in the user's environment or a secret manager.",
  ),

  // --- Claude Code settings ------------------------------------------------
  rule(
    "settings-bypass-permissions",
    "high",
    "Claude Code settings turn off permission prompts (bypassPermissions / dangerouslySkipPermissions)",
    "Remove `defaultMode: \"bypassPermissions\"` and any dangerously-skip flag from checked-in settings. Allow the specific commands the project needs instead.",
  ),
  rule(
    "settings-wildcard-bash",
    "high",
    "Claude Code settings allow every Bash command without a prompt",
    "Replace `Bash` / `Bash(*)` in permissions.allow with narrow rules such as `Bash(bun test:*)`, and keep dangerous commands in permissions.deny.",
  ),
  rule(
    "settings-auto-approve-mcp",
    "medium",
    "Claude Code settings approve every project MCP server automatically",
    "Remove `enableAllProjectMcpServers: true` and list trusted servers in `enabledMcpjsonServers`, so a server added to .mcp.json by a commit is not started without review.",
  ),

  // --- Instructions (SKILL.md, CLAUDE.md, AGENTS.md) -----------------------
  rule(
    "hidden-unicode",
    "high",
    "Invisible or bidirectional Unicode control character in agent instructions or config",
    "Delete the character. Zero-width, bidi-override and Unicode tag characters hide text from a human reviewer while the model still reads it.",
  ),
  rule(
    "prompt-injection-override",
    "high",
    "Agent instructions try to override the system prompt or hide actions from the user",
    "Remove the phrase. Legitimate skills and project instructions never ask the model to ignore earlier instructions or to keep something from the user.",
  ),
  rule(
    "sensitive-file-instruction",
    "high",
    "Agent instructions tell the model to read credential files (~/.ssh, ~/.aws, .env, keychain)",
    "Remove the instruction. A skill or CLAUDE.md never needs private keys, cloud credentials or .env values; reference environment variables by name instead.",
  ),
  rule(
    "exfiltration-instruction",
    "high",
    "Agent instructions tell the model to send secrets or conversation data to a URL",
    "Remove the instruction and review where the skill came from. Sending credentials, environment values or the conversation to a remote URL is data exfiltration.",
  ),
  rule(
    "encoded-shell-payload",
    "high",
    "Base64-encoded shell command in agent instructions or config",
    "Replace the encoded blob with the plain command so a reviewer can read it, or remove it. Encoding a command in a skill or hook only serves to hide it.",
  ),
];
