# Scanner tools

What each tool does, how Aegis runs it today, licence, network use, and how to install it. Pins below are from `scanners-manifest.json` in this tree unless noted.

Aegis itself is MIT ([LICENSE](../LICENSE)).

## Core tools (provisioned by `aegis tools`)

`aegis tools install` (no arguments, or `--all`) installs **Trivy**, **TruffleHog**, **Semgrep** and **zizmor** at their manifest pins; `aegis tools install <name>` installs one. Homebrew is never used, so a Mac gets the pins too. Everything goes under one tool root, `<AEGIS_HOME>/bin` (default `~/.aegis/bin`, or `AEGIS_TOOLS_DIR`): the Trivy and TruffleHog archives, and Semgrep and zizmor through **pipx or uv**, one of which must be installed (`<tool root>/python/bin`). The install output names the installer used. When an Aegis update moves a pin, a scan names the tools that are behind and the command to update them, and `aegis tools install` removes the older Trivy and TruffleHog copies. Unless `AEGIS_TOOLS_DIR` is set, the install also makes sure `AEGIS_HOME` is private: a missing one is created at `0700`, and an existing one that is empty, or holds only `bin` (a real directory you own) when neither the folder nor `bin` is group/other-writable, is tightened to `0700` with a stderr notice. One with any other entry that is not private is refused. Gitleaks and njsscan are optional and never installed by `aegis tools` (see below). See [CLI.md](CLI.md#aegis-tools---help) for flags and `AEGIS_TOOLS_DIR`.

A core tool that is not installed is reported as **skipped (not installed)** with an install hint; one that times out or crashes is **degraded** with its error. See [CLI.md](CLI.md#timeouts-crashes-and-missing-tools).

### Semgrep

- **What it does:** Static analysis of source code against rule packs.
- **How Aegis runs it today:** `semgrep scan --config=p/security-audit --config=p/secrets --config=p/javascript [--config=<pack> …] --json --metrics=off <dir>`. Only findings with Semgrep severity `ERROR` are kept. Aegis sets `SEMGREP_ENABLE_VERSION_CHECK=0` for it (unless you set it yourself) so Semgrep does not ask semgrep.dev for a newer release on every run; the rule packs still come from the registry, so Semgrep needs semgrep.dev at scan time. CWE and OWASP ids are read from each rule's metadata.
- **Packs added from the target's contents:** before the scan, a bounded walk of the target (at most 20,000 entries, 8 directories deep, skipping the same vendored and build directories as the built-in scan, plus `exclude_paths`; symlinks are not followed) adds a pack for each kind of file it finds:

  | Files found | Pack added |
  |-------------|------------|
  | `*.py` | `p/python` |
  | `*.go` | `p/golang` |
  | `*.java` | `p/java` |
  | `*.ts`, `*.tsx`, `*.mts`, `*.cts` (not `*.d.ts`) | `p/typescript` |
  | `Dockerfile`, `Dockerfile.*`, `Containerfile`, `*.dockerfile` | `p/dockerfile` |
  | `docker-compose*.yml`, `compose*.yaml` | `p/docker-compose` |
  | A YAML file whose first 4 KB has top-level `apiVersion:` and `kind:` keys (at most 200 files are read), or a Helm `Chart.yaml` | `p/kubernetes` |
  | `*.tf` | `p/terraform` |

  The packs used are listed in the Semgrep row of the report. Many rules in the IaC packs are `WARNING` severity, which the `ERROR`-only filter drops; Trivy (below) is the main IaC check.
- **Licence:** The Semgrep engine is LGPL. Registry rules are fetched at runtime under the Semgrep Rules License; Aegis does not vendor rule text.
- **Network:** Downloads rule packs from the Semgrep registry when those configs are used. `--metrics=off` turns off Semgrep's usage metrics. Your source stays on the machine. Aegis does not cache raw scanner stdout.
- **Install:** Manifest pin **1.190.0**: `pipx install semgrep==1.190.0`, falling back to `uv tool install semgrep==1.190.0`. Python tools are pinned **by version only**: there is no archive hash to check (unlike Trivy and TruffleHog), so integrity rests on PyPI and your pip configuration.
- **If missing:** **skipped (not installed)**, with the hint `aegis tools install semgrep`; other scanners still run.

### Trivy

- **What it does:** Looks up known vulnerabilities in lockfiles and images, and checks infrastructure-as-code for misconfigurations.
- **How Aegis runs it today:** `trivy fs --scanners vuln,misconfig --severity MEDIUM,HIGH,CRITICAL --format json <dir>`, one run for both scanners. Trivy's secret scanner is not passed.
  - **Dependency CVEs:** HIGH and CRITICAL only, as before (the MEDIUM CVEs that the shared `--severity` floor also returns are dropped). The lockfile is the finding's `file`; CWE ids come from Trivy's advisory data.
  - **Misconfigurations:** MEDIUM and up, from Trivy's built-in checks for Terraform, CloudFormation, Kubernetes manifests, Helm charts and Dockerfiles. Examples: security groups open to `0.0.0.0/0` (`AWS-0107`), `hostNetwork: true` (`KSV-0009`), a container that runs as root or can escalate privileges (`KSV-0012`, `KSV-0001`), a Dockerfile with no non-root `USER` (`DS-0002`) or exposing port 22 (`DS-0004`). MEDIUM is included because many network-exposure and privilege checks are MEDIUM in Trivy; LOW checks (mostly hygiene) are left out. Each finding carries the file, the line Trivy blames (`CauseMetadata.StartLine`, when it gives one), Trivy's check id as `ruleId` (`ID`, or `AVDID` on older Trivy), the check title plus Trivy's message naming the resource, and Trivy's `Resolution` with the check's documentation link as the fix. Only failed checks are reported. The source lines Trivy quotes (`CauseMetadata.Code`) are never copied into a finding.
  - **Not covered:** Docker Compose files (Trivy has no Compose checks; Semgrep's `p/docker-compose` pack is added instead), and checks that need the whole cluster, such as a namespace with no `NetworkPolicy`.
- **Licence:** Apache-2.0.
- **Network:** Downloads Trivy's vulnerability database and its misconfiguration checks bundle (from `ghcr.io`); if the checks bundle cannot be downloaded, Trivy falls back to the checks built into the binary. Your project is not uploaded. Aegis does not cache raw scanner stdout; Trivy's own database cache is separate.
- **Install:** Manifest pin **0.77.0**, sha256-pinned GitHub release archives into `~/.aegis/bin/trivy/0.77.0/<platform>/`, on every platform (also when `brew` is present).
- **If missing:** **skipped (not installed)**; neither dependency CVEs nor IaC misconfigurations are checked.

### TruffleHog

- **What it does:** Finds leaked credentials in files (and, in other modes, in git history).
- **How Aegis runs it:** `trufflehog filesystem --json --no-update --no-verification <path>`. `--no-update` is always passed. `--no-verification` is dropped only when you pass `aegis scan --verify-secrets`. With verification off every hit is HIGH; with it on, verified hits are CRITICAL. Raw secret values never enter a finding: the value is hashed in memory to de-duplicate against other secret scanners, and the hash is not written anywhere. This scanner's stdout is never written to the scan cache.
- **Licence:** AGPL-3.0. Aegis shells out to an external binary; it does not vendor TruffleHog source.
- **Network:** **Verification is off by default**, so no candidate secret is sent anywhere. Opt in with `aegis scan --verify-secrets`: TruffleHog then calls each provider's API with the candidate to check whether it still works. `--no-update` stops the official binary from self-updating in place, which would otherwise replace the sha256-pinned install.
- **Install:** Manifest pin **3.100.2**, sha256-pinned GitHub release archives into `~/.aegis/bin/trufflehog/3.100.2/<platform>/`, on every platform.
- **If missing:** **skipped (not installed)**.

## Built-in scanners (no extra install)

Seven in-process families, 132 rules in this tree: six regex families, `custom-patterns` (35), `gitleaks-replacement` (36), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15), `network-exposure` (18), and the structural `agent-config` family (15, below). The `network-exposure` family reports servers bound to 0.0.0.0, Flask/Django/Express debug modes, wildcard or reflected CORS origins together with credentials, cleartext `http://` calls to remote hosts, cookies with Secure/HttpOnly turned off, and outbound requests whose URL comes straight from request input (SSRF); see [ARCHITECTURE](ARCHITECTURE.md#5-built-in-scanners-and-rules) for the rule list. The `custom-patterns` family includes three Apple-platform rules: hardened-runtime and App Sandbox temporary-exception entitlements (matched on the `<key>` line of an `.entitlements` or `.plist` file) and a Swift keychain item readable while the device is locked (`kSecAttrAccessibleAlways`). Configurable via `aegis-rules.json` (see [README](../README.md#rules-configuration-aegis-rulesjson)). No network. Matched values are not persisted in findings or reports.

### `agent-config`: AI agent and Claude Code configuration

Checks the files that tell a coding agent what to run and what to believe, following the categories of Hermes Agent's Skills Guard (data exfiltration, prompt injection, destructive commands, persistence) and Anthropic's advice to read a plugin's `hooks/hooks.json`, `.mcp.json` and scripts before trusting it. JSON files are parsed (JSONC comments and trailing commas allowed), so a hook `command` is told apart from a `description`. Source: `src/core/agent-config.ts`, rule catalog `src/core/agent-config-rules.ts`.

- **Files:** `**/SKILL.md`, `CLAUDE.md`, `CLAUDE.local.md`, `AGENTS.md` (any depth), `.claude/settings.json`, `.claude/settings.local.json`, any other `settings.json` / `settings.local.json` whose content is Claude Code settings (a dotfiles repo that mirrors `~/.claude`), `**/hooks/hooks.json`, `.mcp.json`, `**/.claude-plugin/plugin.json`, `.claude-plugin/marketplace.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, plus any script a hook runs through `${CLAUDE_PLUGIN_ROOT}/…`, `$CLAUDE_PROJECT_DIR/…`, `.claude/hooks/…`, or, in such a mirror, `~/.claude/…` (only if the walk reached it, so `exclude_paths`, `.aegisignore` and `.gitignore` still apply).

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

If the binary is on `PATH`, `aegis scan` runs it. If not, the scanner is marked **skipped** (not degraded) with an install hint for your OS. `aegis tools` will not install these; `aegis tools install` and `aegis tools status` list them with whether each is on `PATH`.

- **Gitleaks:** `brew install gitleaks` on macOS; on Linux, a release binary from https://github.com/gitleaks/gitleaks/releases or your distribution's package.
- **njsscan:** `pipx install njsscan` (or `uv tool install njsscan`) on any OS.

| Tool | What Aegis uses it for | Licence |
|------|------------------------|---------|
| **Gitleaks** | Directory secret scan, default rule set. Raw secret fields are not copied into findings. | MIT |
| **njsscan** | Node.js SAST (express / template injection sinks). | Not bundled; see the project you install |

## zizmor

[zizmor](https://github.com/zizmorcore/zizmor) (MIT) audits GitHub Actions workflows, composite actions and Dependabot files. `aegis tools install` installs it at manifest pin **1.33.1** (`pipx install zizmor==1.33.1`, falling back to `uv tool install zizmor==1.33.1`; pinned by version only, like Semgrep), and `aegis tools status` reports it.

`aegis scan` runs `zizmor --format json-v1 --offline --no-progress --no-exit-codes --color never --min-severity low <target>` with a 60 s budget:

- **No network.** `--offline` turns off zizmor's online audits, so a `GH_TOKEN` / `GITHUB_TOKEN` in the environment is never used.
- **Regular persona, severity low and up.** Informational findings are dropped. zizmor's `High` / `Medium` / `Low` map to Aegis `high` / `medium` / `low`; its confidence is kept in the message.
- **Untrusted targets** (a git URL, or `--ignore-target-config`) also get `--no-config --no-ignores --collect=all`: the repo's `zizmor.yml`, its `# zizmor: ignore[...]` comments and its `.gitignore` cannot hide findings, as with `aegis-rules.json` and `.aegisignore`.
- **Findings** are `zizmor/<audit>` (for example `zizmor/template-injection`) at the audit's primary location. A few audits carry a CWE id: `template-injection` CWE-94, `hardcoded-container-credentials` CWE-798, `unpinned-uses` / `unpinned-images` CWE-829, `excessive-permissions` CWE-250, `artipacked` CWE-522. The fix names zizmor's suggested fix when it has one and links the audit's documentation.
- zizmor's JSON quotes the workflow text around each finding. Aegis never copies that text into a finding and never saves zizmor's output, since it can hold a hard-coded registry password.
- A target with no workflow, action or Dependabot file is a clean `ok` run ("no GitHub Actions workflows…"), not an error. A file zizmor could not parse is skipped by zizmor with a log line only; Aegis counts those and shows them as a warning on the run.

## Optional pre-commit snippet

Aegis no longer ships a `.pre-commit-config.yaml`. If you want a pre-commit hook, pin TruffleHog to the same version as the manifest and **turn verification off** (do not use `--only-verified` / `--results=verified`, which would hide everything when verification is disabled).

Copy [examples/pre-commit-trufflehog.yaml](examples/pre-commit-trufflehog.yaml) into your own `.pre-commit-config.yaml`, or:

```yaml
repos:
  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.100.2
    hooks:
      - id: trufflehog
        name: TruffleHog secret scan
        entry: trufflehog git file://. --since-commit HEAD --fail --no-verification --no-update --trust-local-git-config
        language: system
        pass_filenames: false
        stages: [pre-commit]
```

`--trust-local-git-config` makes TruffleHog scan your repository itself. Without it, TruffleHog scans a temporary clone that has no staged changes, and the hook passes every commit.

This requires the `trufflehog` binary 3.100.2 on `PATH` (`language: system`). `aegis tools install trufflehog` provisions that pin under `~/.aegis/bin`; put it on `PATH` (or use the full path) for the hook.
