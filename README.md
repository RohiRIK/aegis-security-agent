<p align="center">
  <img src="assets/aegis-watchkeeper.png" alt="The Aegis Watchkeeper owl and shield. External scanners and built-in checks feed a single report that shows findings and coverage." width="100%" />
</p>

# Aegis Security Agent

**One scan. Many tools. One report.** Aegis runs security checks on a repository and combines overlapping findings into a single report. It shows you what it checked, what it found, and which tools did not run.

[![npm version](https://img.shields.io/npm/v/aegis-security-agent.svg)](https://www.npmjs.com/package/aegis-security-agent)
[![MIT license](https://img.shields.io/badge/license-MIT-245C56.svg)](LICENSE)

**The owl sees. You decide.** `aegis scan` is report-only. For a local gate, you can try the separate, opt-in [Aegis Shield](#aegis-shield-experimental) before committing; it is experimental. Neither mode applies fixes.

[Quick start](#quick-start) · [Aegis Shield](#aegis-shield-experimental) · [Read the report](#read-the-report) · [Use it from an agent](#use-it-from-an-agent) · [Documentation](#documentation)

## Quick start

You'll need macOS or Linux, and [Bun](https://bun.sh/) 1.4.5 or newer. Install [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/) so Aegis can provision Semgrep and zizmor; `aegis tools install` puts every tool under `~/.aegis/bin` (or `$AEGIS_HOME/bin`), next to the catalog.

From the repository you want to scan:

```bash
npm install -g aegis-security-agent
aegis tools install
aegis scan .
aegis report latest
```

The first command installs Aegis. The second provisions the four core scanners. The last command reads the saved scan; it doesn't scan again. No server or container runtime is required.

## Aegis Shield (experimental)

> **Do not rely on Shield as your only secret check.** It misses some secrets, such as short passwords and names it does not know, and it can stop commits that are fine. See [known limits](docs/CLI.md#known-limits).

Shield requires Aegis 1.1.0 or newer. It checks what Git will commit, not your unstaged edits:

```bash
aegis check --staged
```

A high or critical finding returns exit 1. Incomplete required coverage returns exit 3 rather than passing. The [optional pre-commit hook](docs/CLI.md#opt-in-pre-commit-hook) is installed only when you ask, preserves existing hooks and runs the built-in text checks without downloading anything.

For npm advisories, choose the built-in matcher with a separately prepared, authenticated snapshot, or use a trusted installed Trivy with a prepared database. Neither mode downloads during the check. Use the built-in matcher for `npm-shrinkwrap.json` with Trivy 0.70.0: that version was verified on `package-lock.json`, but the shrinkwrap check returned incomplete. npm advisory checks are not enabled by the stock hook. [Offline npm options and coverage](docs/CLI.md#offline-npm-advisory-check).

## What gets scanned

| Area | Checks |
| --- | --- |
| Source code | Semgrep and built-in rules flag potentially unsafe patterns. |
| Dependencies and infrastructure | Trivy checks supported lockfiles and infrastructure-as-code files. |
| Secrets | TruffleHog and built-in rules look for exposed credentials. TruffleHog verification with providers is off by default. |
| GitHub Actions | zizmor reviews workflows, composite actions, and Dependabot configuration. |
| Agent configuration | Built-in rules check supported agent settings, hooks, MCP definitions, and instruction files. |

The checks run in parallel with per-tool timeouts. Aegis normalizes findings into the [`aegis/v2` schema](docs/SCHEMA.md) and merges overlapping results where it can, retaining which tools reported them. Use `aegis scan --diff` to check changed files instead of running a full scan. See [scanner coverage and network behavior](docs/TOOLS.md) for the details.

### Rules configuration: aegis-rules.json

For local projects, [aegis-rules.json](aegis-rules.json) shows how to configure individual checks. Project rules can affect coverage. Review the local configuration before interpreting a report. See the [CLI reference](docs/CLI.md) for precedence.

## Read the report

<p align="center">
  <img src="assets/aegis-watchkeeper-report.png" alt="The Watchkeeper uses a magnifier to inspect a report with check, skipped, and warning symbols." width="520" />
</p>

Start with **Coverage**, not the finding count. It lists what was scanned and which tools ran. A missing tool is marked **skipped**; a crash or timeout is reported as **degraded**. Zero findings with missing coverage is not a clean bill of health.

```bash
aegis report latest --min-severity high --limit 20
aegis report latest --format html -o aegis-report.html
```

Use Markdown for a quick review, HTML for a shareable report, JSON for automation, or SARIF for tooling that consumes static-analysis results. `aegis scan` does not return a nonzero exit code merely because it found something. Bad inputs, runs that cannot start, and tool failures with `--strict-tools` are separate from finding severity. If you want a CI gate, define it in your pipeline against the report. [Output formats and exit codes](docs/CLI.md).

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

`aegis_scan` scans a local folder; `aegis_report` reads a saved scan. The Hermes plugin registers no hooks and runs nothing in the background. [Plugin source](hermes-plugin/) · [Setup and data handling](docs/HERMES.md).

### OpenClaw / ClawHub

The [Aegis report skill](clawhub/aegis-security-agent/SKILL.md) summarizes existing local reports. It requires the CLI and Bun on PATH. It does not run scans or install hooks. [Install from ClawHub](https://clawhub.ai/rohirik/aegis-security-agent).

## Upgrading from 0.x

Version 1.0 retired the old enforcement harness. Existing reports remain readable, and normal scans still do not install hooks. Shield's dedicated hook installer is opt-in and does not replace existing hooks. Review any old Aegis hook or OpenCode plugin entries before removing them, and keep entries used by other tools. CI policy can still read the report independently. See the [changelog](CHANGELOG.md) for release details.

## Documentation

- [CLI reference](docs/CLI.md) · [Scanner details](docs/TOOLS.md) · [Report schema](docs/SCHEMA.md)
- [Architecture](docs/ARCHITECTURE.md) · [Security hardening](docs/SECURITY-HARDENING.md)
- [Scheduled scans](docs/CRON.md) · [SIEM export](docs/SIEM.md) · [Full docs index](docs/README.md)

[Contributing](CONTRIBUTING.md) · [MIT license](LICENSE)
