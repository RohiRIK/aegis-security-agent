# Aegis for Hermes

One scan. Many tools. One report. Aegis checks a local project for security problems and saves the results in a single report that Hermes can read back to you.

It only reports. It never blocks a tool call, an edit or a commit, and it runs nothing in the background.

## What you need

- macOS or Linux
- [Bun](https://bun.sh/) 1.4.5 or newer
- The Aegis CLI and its scanners, installed separately
- [uv](https://docs.astral.sh/uv/) or [pipx](https://pipx.pypa.io/), used to install Semgrep and zizmor

```sh
npm install -g aegis-security-agent
aegis tools install
```

## Install the plugin

```sh
hermes plugins install aegis
```

If Hermes did not enable it during the install, run `hermes plugins enable aegis`.

## Use it

Ask Hermes in plain words:

- "Scan this project with Aegis."
- "Scan only the files I changed."
- "Show me the high and critical findings from the last scan."

| Tool | What it does |
| --- | --- |
| `aegis_scan` | Scans a local folder and returns a short summary: counts by severity, tools that did not run, and where the report is saved. |
| `aegis_report` | Reads a saved report, worst findings first. It does not run a scan. |

A full scan can take several minutes on a large project. Git URLs are refused.

## What it checks

- **Source code:** Semgrep and built-in rules
- **Dependencies and infrastructure files:** Trivy
- **Secrets:** TruffleHog and built-in rules
- **GitHub Actions:** zizmor
- **Agent settings, hooks and MCP definitions:** built-in rules

If a scanner is missing, the summary says so. No findings with a missing scanner does not mean the project is clean.

## Settings

| Setting | Default | What it does |
| --- | --- | --- |
| `aegis_bin` | empty | Command that runs the Aegis CLI. Empty means the `AEGIS_BIN` variable, then `aegis` on PATH. |
| `scan_timeout_seconds` | `1800` | Longest time one scan may run before it is stopped. |

## Your data

- Reports are saved on your computer, under `~/.aegis` by default.
- Reports can include file paths and short excerpts from the scanned files. When Hermes reads a report, that text can reach the model provider you configured.
- Hermes can scan any local folder it has access to, also outside the current project.
- External scanners can download rules and databases.
- The CLI gets only a short list of environment variables. API keys and tokens are not passed on.

[Setup and data handling](https://github.com/RohiRIK/aegis-security-agent/blob/main/docs/HERMES.md) · [Source code](https://github.com/RohiRIK/aegis-security-agent) · MIT license
