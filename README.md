<p align="center">
  <img src="assets/logo.svg" alt="Aegis Security Agent" width="128" height="128" />
</p>

<h1 align="center">Aegis Security Agent</h1>

<p align="center">
  <b>One command runs your security scanners and gives you one report.<br/>Report-only: Aegis never blocks, gates or approves anything.</b>
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/aegis-security-agent"><img src="https://img.shields.io/npm/v/aegis-security-agent.svg" alt="npm version" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-yellow.svg" alt="License: MIT" /></a>
  <a href="https://bun.sh"><img src="https://img.shields.io/badge/runtime-Bun-f9f1e1" alt="Runtime: Bun" /></a>
</p>

---

## Why Aegis

- **One run, many tools.** Semgrep, Trivy, TruffleHog and zizmor run in parallel next to 129 built-in rules, each under its own timeout.
- **One report.** Findings are normalized into a single `aegis/v2` schema with CWE and OWASP Top 10 labels, de-duplicated across tools, and saved as JSON, HTML, Markdown and SARIF.
- **Report-only by design.** A scan exits `0` whatever it finds. You decide what to act on, and how to gate CI if you want to.
- **Built for AI agents.** A Claude Code plugin, a `--summary` mode for agents and scripts, and rules that check agent configuration (Claude Code settings, hooks, MCP servers, `CLAUDE.md`, `AGENTS.md`, `SKILL.md`).
- **Nothing to host.** No server, no daemon, no container runtime. Scanners are pinned and checksum-verified.

> [!NOTE]
> **Upgrading from 0.x?** 1.0 is a different tool: it scans and reports, and no longer installs hooks or plugins into your projects. See [Upgrading from 0.x](#upgrading-from-0x).

---

## Quick start

You need [Bun](https://bun.sh) 1.4.5 or newer, plus [`uv`](https://docs.astral.sh/uv/) or `pipx` (used to install Semgrep and zizmor).

```bash
npm i -g aegis-security-agent   # or: bun add -g aegis-security-agent

aegis tools install   # Semgrep, Trivy, TruffleHog, zizmor at pinned versions
aegis scan .          # scan the current directory
aegis report latest   # read the result as Markdown
```

To run from a checkout instead: `git clone https://github.com/RohiRIK/aegis-security-agent.git && cd aegis-security-agent && bun install`, then use `bun src/cli/index.ts` wherever this README writes `aegis`.

<details>
<summary>Installing Bun and uv</summary>

**macOS**

```bash
brew install bun uv
```

**Linux**

```bash
curl -fsSL https://bun.sh/install | bash
curl -LsSf https://astral.sh/uv/install.sh | sh
export PATH="$HOME/.bun/bin:$HOME/.local/bin:$PATH"
```

</details>


---

## Use it from Claude Code

Aegis ships a report-only Claude Code plugin. It adds commands and a usage skill, and never blocks a tool call, an edit or a commit.

```text
/plugin marketplace add RohiRIK/aegis-security-agent
/plugin install aegis@aegis-security
```

| You get | What it does |
|---|---|
| `/aegis:scan [path\|git-url] [flags]` | Runs a scan, then reads and summarizes the critical and high findings |
| `/aegis:report [run] [flags]` | Summarizes a saved scan (default `latest`) without re-running it |
| `aegis:guide` skill | Teaches Claude how to use Aegis: flags, reading reports, triage, CI |
| Background scan (off by default) | Turn on "Background scan after each turn" in `/config`. When the project changed, it runs `aegis scan --diff --summary` in the background and hands Claude the counts on its next turn |

The plugin finds the CLI in this order: `$AEGIS_BIN`, `aegis` on `PATH`, a checkout at `$AEGIS_SOURCE`, or the marketplace clone Claude Code keeps under `~/.claude/plugins/marketplaces/`. Run `aegis tools install` once, or plugin scans use only the built-in rules (and say so). To try a local copy without installing: `claude --plugin-dir ./plugin`.

---

## Use it from Hermes Agent

The `hermes-plugin/` folder is a native [Hermes Agent](https://github.com/NousResearch/hermes-agent) plugin. It is report-only too: it adds two tools and a usage skill, registers no hooks, and runs nothing in the background. Install it from that folder, not from the repository root. Hermes then checks out and security-scans only that folder (five small files), not the docs, tests and detection rules.

```bash
npm i -g aegis-security-agent && aegis tools install   # the CLI the plugin runs (needs Bun)

hermes plugins install RohiRIK/aegis-security-agent/hermes-plugin --no-enable
hermes plugins enable aegis
```

| You get | What it does |
|---|---|
| `aegis_scan` tool | Scans a local folder (default: the working directory) and returns counts, tools that did not run and the catalog path. Git URLs are refused |
| `aegis_report` tool | Reads a saved scan (default `latest`) as Markdown or JSON without re-running it |
| `aegis:aegis` skill | How to run a scan, read it and report it |

The plugin runs the CLI from the plugin setting `aegis_bin`, then `$AEGIS_BIN`, then `aegis` on `PATH`. To use a checkout, set `AEGIS_BIN="bun /path/to/aegis-security-agent/src/cli/index.ts"` in the environment Hermes runs in, or put the same command under `plugins.entries.aegis.settings.aegis_bin` in the profile's `config.yaml`. Check the package before you pin it: `hermes plugins validate ./hermes-plugin --json` and `hermes plugins doctor ./hermes-plugin --ci`.

---

## Everyday commands

| Task | Command |
|---|---|
| Scan the current directory | `aegis scan` |
| Scan another folder | `aegis scan ~/projects/my-app` |
| Scan only what changed vs the default branch | `aegis scan --diff` |
| Scan a git URL you don't trust | `aegis scan https://github.com/example/repo.git --allow-untrusted` |
| Short JSON summary for agents and CI | `aegis scan --summary` |
| Also write a report file | `aegis scan --out report.html` (`.html`, `.md`, `.sarif`, `.json`) |
| Run only some scanners | `aegis scan --scanners semgrep,agent-config` |
| Read the latest scan | `aegis report latest` |
| Only the worst findings | `aegis report latest --min-severity high --limit 20` |
| Export a saved scan | `aegis report my-app --format html -o my-app.html` |
| Check installed scanners | `aegis tools status` |
| Help for one command | `aegis help scan` |

Every flag is listed in [`docs/CLI.md`](docs/CLI.md).

---

## What gets scanned

![The Aegis Watchkeeper owl: how core, optional, and built-in checks run in parallel and feed one report](assets/aegis-watchkeeper.png)

| Scanner | Looks for | Installed by `aegis tools install` |
|---|---|---|
| **Semgrep** 1.158.0 | Code vulnerabilities (SAST). Always runs `p/security-audit`, `p/secrets`, `p/javascript`, and adds language and IaC packs (Python, Go, Java, TypeScript, Docker, Kubernetes, Terraform) when it sees matching files. Keeps `ERROR` results only | Yes (via uv or pipx) |
| **Trivy** 0.70.0 | Vulnerable dependencies in lockfiles, and IaC misconfigurations in Terraform, CloudFormation, Kubernetes, Helm and Dockerfiles | Yes (sha256-pinned) |
| **TruffleHog** 3.95.2 | Leaked secrets. Verification is **off** by default, so candidates are never sent to providers. `--verify-secrets` opts in | Yes (sha256-pinned) |
| **zizmor** 1.33.1 | GitHub Actions workflow, composite action and Dependabot issues. Runs offline | Yes (via uv or pipx) |
| **Built-in rules** | 129 rules in seven families, always available (see below) | Part of Aegis |
| **Gitleaks**, **njsscan** | Secrets / Node.js issues. Optional: run only if already on your `PATH` | No |

**Built-in rule families**

| Family | Rules | Covers |
|---|---|---|
| `custom-patterns` | 35 | Dangerous code patterns: eval, unsafe deserialization, shell injection, XSS sinks, risky PowerShell and shell |
| `gitleaks-replacement` | 33 | Secret and API-key formats, private keys, committed `.env` and credential files |
| `network-exposure` | 18 | Services bound to all interfaces, debug mode on, CORS with credentials, cleartext HTTP, insecure cookies, SSRF |
| `agent-config` | 15 | Risky Claude Code settings, hooks, MCP servers, and agent instruction files |
| `weak-crypto` | 15 | Weak hashes and ciphers, insecure randomness, disabled TLS verification, JWT `none` |
| `path-traversal` | 11 | File paths built from request input, archive entries, traversal sequences |
| `hardcoded-ip` | 2 | Hard-coded IP addresses |

Matched secret values are never written to findings, reports or logs. Details, licences and network behaviour of each tool: [`docs/TOOLS.md`](docs/TOOLS.md).

**When a tool is missing or fails,** the report says so: a missing tool is `skipped` with an install hint, and a tool that times out or crashes is listed as **degraded** with its error. Nothing is hidden.

**De-duplication.** Findings from different tools merge when they are in the same file, within two lines, and share a CWE (or rule id). The merged finding keeps the worst severity and lists every tool that reported it.

---

## Reports

Each scan is saved (unless you pass `--no-catalog`) to:

```text
~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/     # UTC timestamps
  report.json     # canonical aegis/v2 report (docs/SCHEMA.md)
  report.html     # self-contained HTML: heatmap, scanner cards, fix guidance, dark mode
  report.sarif    # SARIF 2.1.0, one run per tool
  summary.json    # counts, tool status, and degraded/skipped tools
```

Reports open with a **Project** section (what the repository is and what it publishes, each statement tied to a file and line; "not identified" when the files do not say) and a **Coverage** section: full or `--diff` mode, the git revision, files scanned and excluded, and which tools ran or were skipped. Set `AEGIS_HOME` to move the catalog. Directories are created `0700` and files `0600`.

**Exit codes**

| Code | Meaning |
|---|---|
| `0` | The scan ran, whatever it found |
| `2` | Usage error (unknown command, flag or scanner name) |
| `3` | Could not run (bad target, clone failure), or a tool failed and you passed `--strict-tools` |
| `130` / `143` | Interrupted (SIGINT / SIGTERM). Running tools are stopped and temp clones removed |

Aegis never fails on findings. To gate a pipeline on severity, read `summary.json`, `report.json` or the SARIF in your own step.

---

## Configuration

Put an `aegis-rules.json` at the root of the scanned project to turn scanners on or off, pin a family's severity, or exclude paths:

```json
{
  "scanners": {
    "hardcoded-ip": { "enabled": false },
    "path-traversal": { "severity": "critical" },
    "gitleaks-replacement": { "entropy_threshold": 4.5 }
  },
  "exclude_paths": ["node_modules/**", "dist/**", "vendor/**", "*.min.js"]
}
```

| Field | Purpose |
|---|---|
| `scanners.<name>.enabled` | `false` turns off a tool or built-in family (`--scanner-enable-all` overrides it) |
| `scanners.<name>.severity` | Built-in families only: force every finding to one severity |
| `scanners.<name>.entropy_threshold` | Built-in families only: change the entropy gate on rules that have one |
| `exclude_paths` | Gitignore-style globs. Skipped by the built-in scan and dropped from every tool's results |

On the command line, `--scanner-disable` beats `--scanners`, which beats `--scanner-enable-all`, which beats the config file.

**Untrusted targets.** For a git URL, the clone's `aegis-rules.json`, `.aegisignore` and `.gitignore` are ignored so the repo can't silence the scan. Pass `--ignore-target-config` to do the same for a local checkout you don't trust. Clones are shallow, size-limited (2048 MB by default) and deleted afterwards.

---

## CI and scheduled scans

- **CI:** run `aegis tools install --ci` (fails if a tool is not at its pinned version), then `aegis scan --summary` or `--out report.sarif`, and upload or check the output yourself.
- **Cron:** `deploy/cron/aegis-scan.sh` scans a list of paths or git URLs on a schedule. See [`docs/CRON.md`](docs/CRON.md).
- **SIEM:** ship `report.json`, `summary.json` or SARIF. See [`docs/SIEM.md`](docs/SIEM.md).

---

## Upgrading from 0.x

1.0 replaces the 0.x security harness with a scanner that only reports. There is no data to migrate: reports from 0.x stay readable in `~/.aegis`, and the scan cache refreshes itself. What changes is what Aegis puts in your projects.

**Removed in 1.0:** `aegis install`, `aegis verdict`, the SAFE / RISKY / BLOCKED verdicts and their exit codes, the Claude Code and OpenCode hooks, the sandbox, and `aegis-policy.json`. `aegis scan` now exits `0` whenever it ran. See [`CHANGELOG.md`](CHANGELOG.md) for the full list.

**Files 0.x may have left in a project.** `aegis scan` names the first three when it finds them. It never edits or deletes them.

| File | What to do |
|---|---|
| `opencode.json` | Remove the Aegis plugin entry (or the file, if Aegis wrote it). OpenCode cannot load the removed plugin |
| `.claude/hooks.json` | Delete it if it only holds Aegis hooks (they run `dist/hooks/*.js`, which 1.0 no longer ships) |
| `aegis-policy.json` | Delete it. 1.0 ignores it; use [`aegis-rules.json`](#configuration) instead |
| `.claude/agents/aegis.md`, `.opencode/`, the `AgentTrustBoundaries`, `CommandPathSafety` and `SecretSafeHandling` skills under `.claude/skills/`, `.claudeignore` | Optional. Remove them, or keep `.claudeignore` if you still want it |

**Replacements:** use the [Claude Code plugin](#use-it-from-claude-code) (`/aegis:scan`, `/aegis:report`) instead of the old hooks and agent, and gate CI yourself on `summary.json` or SARIF instead of the old exit codes.

---

## Roadmap

**Shipped in 1.0.0**

- `aegis scan` orchestrating Semgrep, Trivy, TruffleHog and zizmor, plus the built-in rules
- CWE and OWASP Top 10 labels on every built-in rule, and OWASP labels derived from the CWE for every external tool
- Network-exposure and agent-config rule families, Trivy IaC checks, language-aware Semgrep packs
- `--diff` scans and the Coverage report section
- Claude Code plugin with `/aegis:scan`, `/aegis:report` and the `aegis:guide` skill
- CLI polish: `--version`, `--summary`, `report --min-severity/--limit`, `aegis help <command>`

**Planned**

- `aegis explain <CWE|OWASP|rule>`, built on the CWE → OWASP 2021 table (`src/core/cwe-owasp.ts`) and the built-in rule taxonomy (`src/core/rule-taxonomy.ts`), which already label every finding.
- `aegis rules update`

**Under consideration**

- An exposure inventory section in the report
- Triage notes on findings
- OSV-Scanner and package behaviour checks

---

## Documentation

| Doc | What's in it |
|---|---|
| [`docs/CLI.md`](docs/CLI.md) | Every command and flag |
| [`docs/TOOLS.md`](docs/TOOLS.md) | Each scanner: what it checks, licence, network use, install |
| [`docs/SCHEMA.md`](docs/SCHEMA.md) | The `aegis/v2` report and finding schema |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Package layout, provisioner, catalog, release pipeline |
| [`docs/SECURITY-HARDENING.md`](docs/SECURITY-HARDENING.md) | How the scan path is hardened |
| [`docs/CRON.md`](docs/CRON.md) · [`docs/SIEM.md`](docs/SIEM.md) | Scheduled scans and SIEM export |
| [`plugin/skills/guide/SKILL.md`](plugin/skills/guide/SKILL.md) | The plugin's usage guide |
| [`docs/README.md`](docs/README.md) | Full docs index |

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md). Pull requests that change behaviour update the docs in the same PR.

## License

[MIT](LICENSE)
