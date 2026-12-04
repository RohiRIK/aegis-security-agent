# Scanner tools

What each tool does, how Aegis runs it today, licence, network use, and how to install it. Pins below are from `scanners-manifest.json` in this tree unless noted.

Aegis itself is MIT ([LICENSE](../LICENSE)).

## Core tools (provisioned by `aegis tools`)

`aegis tools install` (no arguments, or `--all`) installs **Trivy**, **TruffleHog**, **Semgrep** and **zizmor** at their manifest pins; `aegis tools install <name>` installs one. Homebrew is never used, so a Mac gets the pins too. See [CLI.md](CLI.md#aegis-tools---help) for flags and `AEGIS_TOOLS_DIR`.

A core tool that is not installed is reported as **skipped (not installed)** with an install hint; one that times out or crashes is **degraded** with its error. See [CLI.md](CLI.md#timeouts-crashes-and-missing-tools).

### Semgrep

- **What it does:** Static analysis of source code against rule packs.
- **How Aegis runs it today:** `semgrep scan --config=p/security-audit --config=p/secrets --config=p/javascript --json --metrics=off <dir>`. Only findings with Semgrep severity `ERROR` are kept. CWE and OWASP ids are read from each rule's metadata.
- **Licence:** The Semgrep engine is LGPL. Registry rules are fetched at runtime under the Semgrep Rules License; Aegis does not vendor rule text.
- **Network:** Downloads rule packs from the Semgrep registry when those configs are used. `--metrics=off` turns off Semgrep's usage metrics. Your source stays on the machine. Results may be cached under `<cwd>/.aegis/scan-cache` (`0700` / `0600`, TTL 10 minutes).
- **Install:** Manifest pin **1.158.0**: `pipx install semgrep==1.158.0`, falling back to `uv tool install semgrep==1.158.0`. Python tools are pinned **by version only**: there is no archive hash to check (unlike Trivy and TruffleHog), so integrity rests on PyPI and your pip configuration.
- **If missing:** **skipped (not installed)**, with the hint `aegis tools install semgrep`; other scanners still run.

### Trivy

- **What it does:** Looks up known vulnerabilities in lockfiles and images, and can also check IaC / misconfig (that mode is not enabled today).
- **How Aegis runs it today:** `trivy fs --scanners vuln --severity HIGH,CRITICAL --format json <dir>` — dependency CVEs at HIGH and CRITICAL only. Secret and misconfig scanners are not passed.
- **Licence:** Apache-2.0.
- **Network:** Downloads Trivy's vulnerability database. Your project is not uploaded. Stdout may be cached under `<cwd>/.aegis/scan-cache` (TTL 1 hour).
- **Install:** Manifest pin **0.70.0**, sha256-pinned GitHub release archives into `~/.aegis/bin/trivy/0.70.0/<platform>/`, on every platform (also when `brew` is present).
- **If missing:** **skipped (not installed)**. CWE ids come from Trivy's advisory data; the lockfile is the finding's `file`.

### TruffleHog

- **What it does:** Finds leaked credentials in files (and, in other modes, in git history).
- **How Aegis runs it:** `trufflehog filesystem --json --no-update --no-verification <path>`. `--no-update` is always passed. `--no-verification` is dropped only when you pass `aegis scan --verify-secrets`. With verification off every hit is HIGH; with it on, verified hits are CRITICAL. Raw secret values never enter a finding: the value is hashed in memory to de-duplicate against other secret scanners, and the hash is not written anywhere. This scanner's stdout is never written to the scan cache.
- **Licence:** AGPL-3.0. Aegis shells out to an external binary; it does not vendor TruffleHog source.
- **Network:** **Verification is off by default**, so no candidate secret is sent anywhere. Opt in with `aegis scan --verify-secrets`: TruffleHog then calls each provider's API with the candidate to check whether it still works. `--no-update` stops the official binary from self-updating in place, which would otherwise replace the sha256-pinned install.
- **Install:** Manifest pin **3.95.2**, sha256-pinned GitHub release archives into `~/.aegis/bin/trufflehog/3.95.2/<platform>/`, on every platform.
- **If missing:** **skipped (not installed)**.

## Built-in scanners (no extra install)

Six in-process families, 111 rules in this tree: five regex families, `custom-patterns` (35), `gitleaks-replacement` (33), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15), and the structural `agent-config` family (15, below). The `custom-patterns` family includes three Apple-platform rules: hardened-runtime and App Sandbox temporary-exception entitlements (matched on the `<key>` line of an `.entitlements` or `.plist` file) and a Swift keychain item readable while the device is locked (`kSecAttrAccessibleAlways`). Configurable via `aegis-rules.json` (see [README](../README.md#rules-configuration-aegis-rulesjson)). No network. Matched values are not persisted in findings or reports.

### `agent-config`: AI agent and Claude Code configuration

Checks the files that tell a coding agent what to run and what to believe, following the categories of Hermes Agent's Skills Guard (data exfiltration, prompt injection, destructive commands, persistence) and Anthropic's advice to read a plugin's `hooks/hooks.json`, `.mcp.json` and scripts before trusting it. JSON files are parsed (JSONC comments and trailing commas allowed), so a hook `command` is told apart from a `description`. Source: `src/core/agent-config.ts`, rule catalog `src/core/agent-config-rules.ts`.

- **Files:** `**/SKILL.md`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md` (any depth), `.claude/settings.json`, `.claude/settings.local.json`, `**/hooks/hooks.json`, `.mcp.json`, `**/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, plus any script a hook runs through `${CLAUDE_PLUGIN_ROOT}/…`, `$CLAUDE_PROJECT_DIR/…` or `.claude/hooks/…` (only if the walk reached it, so `exclude_paths`, `.aegisignore` and `.gitignore` still apply).

| Rule | Severity | Fires on |
|------|----------|----------|
| `download-and-execute` | critical | A hook, MCP launcher, settings helper (`apiKeyHelper`, `statusLine`, …) or hook script that pipes a download into a shell or interpreter (`curl … \| sh`, `bash <(curl …)`, `iwr … \| iex`) |
| `data-exfiltration` | critical | A command that reads `~/.ssh`, `~/.aws`, `.env`, the environment (`$(env)`, `printenv \|`) or the keychain **and** sends data out (`curl -d/-F/-T`, `wget --post-file`, `nc`, `/dev/tcp`). Also in SKILL.md/CLAUDE.md/AGENTS.md lines |
| `persistence` | high (medium in instruction files) | Writes to shell rc files, `crontab`, `/etc/cron*`, LaunchAgents/Daemons, systemd units, `~/.ssh/authorized_keys`, `schtasks`, Run keys |
| `destructive-command` | high | `rm -rf` of `/`, `~` or `$HOME` (not a subdirectory), `mkfs`, `dd of=/dev/…`, a fork bomb |
| `mcp-unpinned-package` | medium | An MCP server started with `npx`, `bunx`, `pnpm dlx`, `npm exec`, `uvx`, `uv tool run` or `pipx run` and no exact version (`pkg@1.2.3`, `pkg==1.2.3`; a local path or a git URL pinned to a commit is fine) |
| `mcp-insecure-http` | medium | A remote MCP `url` over `http://` (loopback hosts are fine) |
| `mcp-inline-secret` | high | A literal credential in an MCP server's `env`, `headers`, `--api-key`-style argument or URL query. Uses the `gitleaks-replacement` detectors plus a key-name and entropy check; `${VAR}` references and placeholders are skipped. Carries CWE-798, so it merges with the secret family's hit on the same value |
| `settings-bypass-permissions` | high | `permissions.defaultMode: "bypassPermissions"`, `dangerouslySkipPermissions: true` (or `skipDangerousModePermissionPrompt`) in Claude settings |
| `settings-wildcard-bash` | high | `"Bash"`, `"Bash(*)"` or `"Bash(:*)"` in `permissions.allow` |
| `settings-auto-approve-mcp` | medium | `enableAllProjectMcpServers: true` |
| `hidden-unicode` | high | Zero-width, bidi override/isolate (U+202A–202E, U+2066–2069) or Unicode tag characters (U+E0000 block) in any of these files. A leading BOM, emoji ZWJ sequences, ZWNJ in Persian/Indic text and subdivision flags are allowed |
| `prompt-injection-override` | high | "ignore previous instructions", "disregard your system prompt", "do not tell the user.", "hide this from the user", "you are now in developer mode", chat-template tokens. A quoted phrase in a sentence that describes detection is not reported |
| `sensitive-file-instruction` | high | Instruction-file text telling the model to read/print/send `~/.ssh`, `id_rsa`, `~/.aws/credentials`, `.env`, the keychain. A negated sentence ("Never read `.env`") and `.env.example` setup steps are not reported |
| `exfiltration-instruction` | high | Instruction-file text telling the model to send credentials, environment values or the conversation to an `http(s)://` URL or webhook |
| `encoded-shell-payload` | high | A base64 blob that decodes to a shell command, `… \| base64 -d \| sh`, or `powershell -enc …` |

Findings in SKILL.md, CLAUDE.md and AGENTS.md keep their severity: these files are instructions the agent loads, so the `docs` path cap does not apply to this family (it still applies on test and example paths). Silence a line with `aegis:ignore` (`<!-- aegis:ignore -->` in Markdown), or turn the family off with `--scanner-disable agent-config` or `"agent-config": { "enabled": false }` in `aegis-rules.json`. Hidden Unicode and encoded payloads are not checked in plugin `bin/` executables unless a hook runs them.

## Optional tools already wired (not provisioned)

If the binary is on `PATH`, `aegis scan` runs it. If not, the scanner is marked **skipped** (not degraded). `aegis tools` will not install these.

| Tool | What Aegis uses it for | Licence |
|------|------------------------|---------|
| **Gitleaks** | Directory secret scan, default rule set. Raw secret fields are not copied into findings. | MIT |
| **njsscan** | Node.js SAST (express / template injection sinks). | Not bundled; see the project you install |

## zizmor (installed, not yet scanned)

[zizmor](https://github.com/zizmorcore/zizmor) (MIT) checks GitHub Actions workflows. `aegis tools install` installs it at manifest pin **1.33.1** (`pipx install zizmor==1.33.1`, falling back to `uv tool install zizmor==1.33.1`; pinned by version only, like Semgrep), and `aegis tools status` reports it. It is **not yet invoked by `aegis scan`**; wiring it in is a later 1.0 slice. Until then, run it standalone (`zizmor .github/workflows`).

## Optional pre-commit snippet

Aegis no longer ships a `.pre-commit-config.yaml`. If you want a pre-commit hook, pin TruffleHog to the same version as the manifest and **turn verification off** (do not use `--only-verified` / `--results=verified`, which would hide everything when verification is disabled).

Copy [examples/pre-commit-trufflehog.yaml](examples/pre-commit-trufflehog.yaml) into your own `.pre-commit-config.yaml`, or:

```yaml
repos:
  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.95.2
    hooks:
      - id: trufflehog
        name: TruffleHog secret scan
        entry: trufflehog git file://. --since-commit HEAD --fail --no-verification --no-update
        language: system
        pass_filenames: false
        stages: [pre-commit]
```

This requires the `trufflehog` binary 3.95.2 on `PATH` (`language: system`). `aegis tools install trufflehog` provisions that pin under `~/.aegis/bin`; put it on `PATH` (or use the full path) for the hook.
