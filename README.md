<p align="center">
  <img src="assets/aegis-watchkeeper.png" alt="The Aegis Watchkeeper owl and shield. External scanners and built-in checks feed a single report that shows findings and coverage." width="100%" />
</p>

# Aegis Security Agent

**One scan. Many tools. One report.** Aegis runs security checks on a repository and combines overlapping findings into a single report. It shows you what it checked, what it found, and which tools did not run.

[![npm version](https://img.shields.io/npm/v/aegis-security-agent.svg)](https://www.npmjs.com/package/aegis-security-agent)
[![MIT license](https://img.shields.io/badge/license-MIT-245C56.svg)](LICENSE)

**The owl sees. You decide.** Aegis reports findings. It does not apply fixes, approve changes, or fail CI because a finding exists.

[Quick start](#quick-start) · [Read the report](#read-the-report) · [Use it from an agent](#use-it-from-an-agent) · [Documentation](#documentation)

## Quick start

You'll need [Bun](https://bun.sh/) 1.4.5 or newer. Install [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/) so Aegis can provision Semgrep and zizmor; `aegis tools install` puts every tool under `~/.aegis/bin` (or `$AEGIS_HOME/bin`), next to the catalog.

From the repository you want to scan:

```bash
npm install -g aegis-security-agent
aegis tools install
aegis scan .
aegis report latest
```

The first command installs Aegis. The second provisions the four core scanners. The last command reads the saved scan; it doesn't scan again. No server or container runtime is required.

## What gets scanned

| Area | Checks |
| --- | --- |
| Source code | Semgrep and built-in rules flag potentially unsafe patterns. |
| Dependencies and infrastructure | Trivy checks supported lockfiles and infrastructure-as-code files. |
| Secrets | TruffleHog and built-in rules look for exposed credentials. TruffleHog verification with providers is off by default. |
| GitHub Actions | zizmor reviews workflows, composite actions, and Dependabot configuration. |
| Agent configuration | Built-in rules check supported agent settings, hooks, MCP definitions, and instruction files. |

The checks run in parallel with per-tool timeouts. Aegis normalizes findings into the [`aegis/v2` schema](docs/SCHEMA.md) and merges overlapping results where it can, retaining which tools reported them. Use `aegis scan --diff` to check changed files instead of running a full scan. See [scanner coverage and network behavior](docs/TOOLS.md) for the details.

## Read the report

<p align="center">
  <img src="assets/aegis-watchkeeper-report.png" alt="The Watchkeeper uses a magnifier to inspect a report with check, skipped, and warning symbols." width="520" />
</p>

Start with **Coverage**, not the finding count. It lists what was scanned and which tools ran. A missing tool is marked **skipped**; a crash or timeout is reported as **degraded**. Zero findings with missing coverage is not a clean bill of health.

```bash
aegis report latest --min-severity high --limit 20
aegis report latest --format html -o aegis-report.html
```

Use Markdown for a quick review, HTML for a shareable report, JSON for automation, or SARIF for tooling that consumes static-analysis results. Aegis does not return a nonzero exit code on findings. Bad inputs, runs that cannot start, and tool failures with `--strict-tools` are separate from finding severity. If you want a CI gate, define it in your pipeline against the report. [Output formats and exit codes](docs/CLI.md).

## Use it from an agent

<p align="center">
  <img src="assets/aegis-watchkeeper-agents.png" alt="The same Watchkeeper owl and shield join two terminal windows, representing Claude Code and Hermes." width="520" />
</p>

Both integrations use the Aegis CLI. Install it and its scanners with the Quick start above first.

### Claude Code

```text
/plugin marketplace add RohiRIK/aegis-security-agent
/plugin install aegis@aegis-security
```

Use `/aegis:scan` to run a scan and `/aegis:report` to triage saved results. The plugin does not block tool calls, edits, or commits. Background scanning is off by default. [Claude Code usage skill](plugin/skills/guide/SKILL.md).

### Hermes Agent

```bash
hermes plugins install RohiRIK/aegis-security-agent/hermes-plugin --no-enable
hermes plugins enable aegis
```

`aegis_scan` scans a local folder; `aegis_report` reads a saved scan. The Hermes plugin registers no hooks and runs nothing in the background. [Plugin source](hermes-plugin/).

## Upgrading from 0.x

Version 1.0 replaces the old enforcement harness with a report-only scanner. Existing reports remain readable; Aegis no longer installs hooks or plugins into projects. Review any old Aegis hook or OpenCode plugin entries before removing them, and keep entries used by other tools. Replace old policy-based CI gating with a step that reads the report. See the [changelog](CHANGELOG.md) for release details.

## Documentation

- [CLI reference](docs/CLI.md) · [Scanner details](docs/TOOLS.md) · [Report schema](docs/SCHEMA.md)
- [Architecture](docs/ARCHITECTURE.md) · [Security hardening](docs/SECURITY-HARDENING.md)
- [Scheduled scans](docs/CRON.md) · [SIEM export](docs/SIEM.md) · [Full docs index](docs/README.md)

[Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
