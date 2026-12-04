<p align="center">
  <img src="assets/logo.svg" alt="Aegis Security Agent" width="128" height="128" />
</p>

# Aegis Security Agent

Aegis is a scan-and-report orchestrator. It runs security CLI tools together, collects their findings into one JSON / HTML / Markdown / SARIF report, and never blocks, gates or approves anything.

It coordinates **Semgrep**, **Trivy**, **TruffleHog** and **zizmor**, seven built-in scanner families (including network exposure and agent configuration), and **Gitleaks** or **njsscan** if they are already on your `PATH`. Tools run in parallel, each under its own timeout. Findings are normalized into one `aegis/v2` schema (with CWE ids and OWASP Top 10 labels: from the tool's metadata, or from Aegis's own mapping for the built-in rules), de-duplicated across tools, and cataloged under `~/.aegis`. There is no server, no daemon and no container runtime.

**Still planned for 1.0.0** (later slices, not in this tree yet): a CWE → OWASP table for external tools that report only a CWE, `aegis explain` and `aegis rules update`. Do not treat those as available today. The [Claude Code plugin](#claude-code-plugin) is in the tree.

The package version in this repository is **0.3.0**, which has not been published. npm latest is **0.2.1** (published 2026-05-09) and **does not include `aegis scan`**. Install from source until 1.0.0 is on npm.

[![npm version](https://img.shields.io/npm/v/aegis-security-agent.svg)](https://www.npmjs.com/package/aegis-security-agent)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Runtime: Bun](https://img.shields.io/badge/runtime-Bun-f9f1e1)](https://bun.sh)

---

## Quick start (from source, today)

Requires [Bun](https://bun.sh) 1.4.5 or newer. The `aegis` bin is `bin/aegis.ts` (shebang `#!/usr/bin/env bun`).

`aegis tools install` (no arguments) installs every tool at its pinned version: Trivy 0.70.0 and TruffleHog 3.95.2 from sha256-pinned release archives into `~/.aegis/bin`, and Semgrep 1.158.0 and zizmor 1.33.1 with `pipx` (or `uv`). It never uses Homebrew, even when `brew` is installed, because brew would install its own latest instead of the pin.

### macOS

```bash
brew install bun uv        # uv (or pipx) installs Semgrep and zizmor at their pins

git clone https://github.com/RohiRIK/aegis-security-agent.git
cd aegis-security-agent
bun install

bun src/cli/index.ts tools install
bun src/cli/index.ts scan .
```

If you prefer brew's own builds, `brew install semgrep trivy trufflehog zizmor` also works: Aegis finds tools on `PATH`. Those are brew's latest versions, not the pins, and `aegis tools status` shows them as `system` or `outdated`.

After a build, `bun bin/aegis.ts scan .` also works (`bin/aegis.ts` loads `dist/cli/index.js`).

### Linux

```bash
curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$HOME/.local/bin:$PATH"
# uv or pipx must be installed for Semgrep and zizmor

git clone https://github.com/RohiRIK/aegis-security-agent.git
cd aegis-security-agent
bun install

bun src/cli/index.ts tools install     # all four tools, at their pins
bun src/cli/index.ts scan .
```

`aegis tools install <name>` installs one tool. `--ci` fails if a tool does not end up resolving to its pinned version (for example, an older Semgrep earlier on `PATH`).

### After 1.0.0 is on npm

```bash
npm i -g aegis-security-agent
aegis tools install
aegis scan .
```

Until then, do not use `npm i -g aegis-security-agent` or `bunx aegis-security-agent` for this flow.

---

## What a scan does

`aegis scan` (default target: the current directory) runs, in parallel:

| Tool | Role | If not installed |
|------|------|------------------|
| **Semgrep** | SAST with registry packs `p/security-audit`, `p/secrets` and `p/javascript`, plus `p/python`, `p/golang`, `p/java`, `p/typescript`, `p/dockerfile`, `p/docker-compose`, `p/kubernetes` or `p/terraform` when the target holds matching files (fetched at run time, never vendored), `--metrics=off`. Only `ERROR`-severity results are kept. CWE / OWASP ids come from the rule metadata. | **skipped** with an install hint |
| **Trivy** | `trivy fs --scanners vuln,misconfig --severity MEDIUM,HIGH,CRITICAL`: lockfile CVEs (HIGH and CRITICAL kept; CWE ids from the advisory) and IaC misconfigurations (MEDIUM and up) in Terraform, CloudFormation, Kubernetes, Helm and Dockerfiles, such as security groups open to `0.0.0.0/0`, `hostNetwork`, containers running as root and exposed ports. | skipped |
| **TruffleHog** | `trufflehog filesystem --json --no-update --no-verification`. **Verification is off by default**: candidate secrets are never sent to their providers, and every hit is HIGH. `--verify-secrets` opts in (verified hits become CRITICAL). `--no-update` is always passed so the binary cannot replace its own pin. | skipped |
| **Built-in families** (always available) | 129 rules in seven families: `custom-patterns` (35), `gitleaks-replacement` (33), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15), `network-exposure` (18), and `agent-config` (15: Claude Code settings, hooks, MCP servers, SKILL.md/CLAUDE.md/AGENTS.md; see [docs/TOOLS.md](docs/TOOLS.md#agent-config-ai-agent-and-claude-code-configuration)). Matched secret values are not written into findings, reports or logs. | n/a |
| **Gitleaks**, **njsscan** (optional) | Run only if the binary is on `PATH`. Not installed by `aegis tools`. | skipped |
| **zizmor** | GitHub Actions audit of workflows, composite actions and Dependabot files: `zizmor --format json-v1 --offline --no-exit-codes --min-severity low` (regular persona, no network). For a target whose config is not trusted (a git URL, or `--ignore-target-config`) it also gets `--no-config --no-ignores --collect=all`, so the repo cannot silence it. A repo with no workflows is a clean `ok` run; workflow files zizmor could not parse are a warning. | skipped |

A tool that is not installed is reported as `skipped (not installed)` with how to install it. A tool that times out or crashes (unexpected exit code) is reported as `timeout` / `error` with its stderr, and listed as **degraded**. Neither is hidden.

Findings are then de-duplicated across tools: two findings from different tools merge when they are in the same file, within two lines of each other, and share a CWE id (or, when either has none, the same rule id). Secret findings that both carry a value hash merge only when it is the same secret. The merged finding keeps the worst severity and lists every tool that reported it.

A successful run writes, unless you pass `--no-catalog`:

```
~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/
  report.json      # canonical aegis/v2 report (see docs/SCHEMA.md)
  report.html      # self-contained HTML (heatmap, scanner cards, fix guidance, dark mode)
  report.sarif     # SARIF 2.1.0, one run per tool
  summary.json     # repo, commit, severity counts, totals, per-tool counts and status, degraded/skipped/disabled tools
```

The `<YYYY-MM-DD>` and `<HHMMSS>` path segments are **UTC** (`Date.toISOString()`), not the local timezone. Override the catalog root with `AEGIS_HOME`. Directories are `0700` and files `0600`. `--out <file>` also writes a report where you choose (format from the extension: `.html`, `.md`, `.sarif`, `.json`). `--json` prints the `aegis/v2` report on stdout; `--summary` prints only the short summary (counts, tool status, `catalogPath`), which is what agents and CI scripts usually want.

Re-render any catalogued run later:

```bash
aegis report latest                    # Markdown to stdout
aegis report latest --min-severity high --limit 20   # just the worst findings
aegis report my-app --format html -o my-app.html
aegis report my-app/2026-12-03/223802 --format sarif
```

```bash
# Local path (also accepted as a positional argument)
bun src/cli/index.ts scan ~/projects/my-app

# Untrusted git URL: shallow clone (--depth 1) into a 0700 temp dir,
# size-guarded (default 2048 MB), cleaned up afterwards.
bun src/cli/index.ts scan https://github.com/example/repo.git --allow-untrusted
```

**Exit codes:** `0` = the scan ran (whatever it found); `2` = usage error (unknown command or flag, bad flag value, unknown scanner name); `3` = it could not run (bad target, clone failure, runtime error), or, only with `--strict-tools`, a tool timed out or crashed; `130` / `143` = interrupted by SIGINT / SIGTERM (running tools, an in-flight `git clone` and `--version` probes are stopped first, and a temp clone is removed). Aegis does not gate on findings. To fail a pipeline on severity, read `summary.json`, `report.json` or the SARIF yourself.

Full command reference: [`docs/CLI.md`](docs/CLI.md). Report schema: [`docs/SCHEMA.md`](docs/SCHEMA.md). Tool licences, network behaviour and install details: [`docs/TOOLS.md`](docs/TOOLS.md).

---

## Rules configuration (`aegis-rules.json`)

For a **local** target, Aegis reads `aegis-rules.json` at the scan root if present. A cloned git URL is untrusted, so that file (and the clone's `.aegisignore` and `.gitignore`) is ignored and defaults apply. For a local checkout you don't trust, pass `--ignore-target-config` to do the same.

The parser accepts this shape (unknown keys are ignored):

```json
{
  "scanners": {
    "custom-patterns": { "enabled": true, "severity": "high" },
    "gitleaks-replacement": { "enabled": true, "entropy_threshold": 4.5, "severity": "high" },
    "path-traversal": { "enabled": true, "severity": "critical" },
    "hardcoded-ip": { "enabled": false, "severity": "medium" },
    "weak-crypto": { "enabled": true, "severity": "high" },
    "network-exposure": { "enabled": true },
    "njsscan": { "enabled": false }
  },
  "exclude_paths": ["node_modules/**", ".git/**", "dist/**", "*.min.js", "vendor/**"]
}
```

| Field | Purpose |
|---|---|
| `scanners.<name>.enabled` | `false` disables that tool or built-in family (overridable with `--scanner-enable-all`) |
| `scanners.<name>.severity` | Built-in families only: forces all findings from that family to a fixed severity |
| `scanners.<name>.entropy_threshold` | Built-in families only: overrides the Shannon entropy gate on rules that already have one |
| `exclude_paths` | Gitignore-style globs. Applied to the built-in walk, and used to drop matching findings from every scanner |

`custom_scanners` is accepted as a legacy name for `scanners` (when both are present, `scanners` wins per scanner).

`--scanners <a,b>`, `--scanner-disable <a,b>` and `--scanner-enable-all` select **any** tool or built-in family by name. Precedence: `--scanner-disable` > `--scanners` > `--scanner-enable-all` > config `enabled` > default on.

---

## Scheduled scans

An optional wrapper, `deploy/cron/aegis-scan.sh`, runs `aegis scan --target` for each configured path or git URL and writes the usual catalog. See [`docs/CRON.md`](docs/CRON.md).

---

## Claude Code plugin

`plugin/` is a Claude Code plugin, listed in this repo's `.claude-plugin/marketplace.json` (marketplace `aegis-security`). It is **report-only**: it adds commands and a skill, and an optional background scan that cannot block a tool call, an edit or a commit.

```text
/plugin marketplace add RohiRIK/aegis-security-agent
/plugin install aegis@aegis-security
```

| Part | What it does |
|------|--------------|
| `/aegis:scan [path\|git-url] [flags]` | Runs `aegis scan … --summary`, then reads the critical and high findings and summarizes them |
| `/aegis:report [run] [flags]` | Summarizes a catalogued scan (default `latest`) without re-running anything |
| `aegis:guide` skill | How and when to use Aegis: flags, reading reports, triage, CI. Claude loads it when security scanning comes up; `/aegis:guide` shows it |
| Background scan (off by default) | An `async` `Stop` hook. Turn on "Background scan after each turn" for the plugin in `/config`. When the project changed since the last scan (git `HEAD` + `git status`), it runs `aegis scan --diff --summary` in the background (only files changed versus the default branch, plus uncommitted and untracked ones; a full scan outside git) and gives Claude the counts on its next turn. It always exits 0 and never waits |

The plugin runs the CLI through `plugin/scripts/aegis`, which uses the first of: `$AEGIS_BIN` (a command line, as in the cron wrapper), `aegis` on `PATH` if it answers `--version`, `$AEGIS_SOURCE` (a checkout of this repo, run with Bun), or the marketplace clone Claude Code keeps under `~/.claude/plugins/marketplaces/`. The checkout options need Bun on `PATH`. Install the scanners once with `aegis tools install`, or the plugin's scans run the built-in rules only and say so.

Try a local copy without installing: `claude --plugin-dir ./plugin`.

---

## Planned for 1.0.0

These are approved direction, not current behaviour:

- A CWE → OWASP 2021 table for external findings that carry only a CWE (Trivy, njsscan), used by the report and by `aegis explain <CWE|OWASP|rule>`. The built-in rules already carry both (`src/core/rule-taxonomy.ts`).
- `aegis rules update`
- Cursor skill loading for the plugin's skills (untested)

---

## Documentation

- [`docs/README.md`](docs/README.md) — index
- [`docs/CLI.md`](docs/CLI.md) — command reference, matching the CLI as it is today
- [`plugin/skills/guide/SKILL.md`](plugin/skills/guide/SKILL.md) — the plugin's usage guide (also readable on its own)
- [`docs/SCHEMA.md`](docs/SCHEMA.md) — the `aegis/v2` report and finding schema
- [`docs/TOOLS.md`](docs/TOOLS.md) — scanners, licences, network use, install, optional pre-commit snippet
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — package layout, provisioner, catalog, release pipeline
- [`docs/CRON.md`](docs/CRON.md) — scheduled scans
- [`docs/SIEM.md`](docs/SIEM.md) — shipping `report.json`, `summary.json` or SARIF to a SIEM
- [`docs/SECURITY-HARDENING.md`](docs/SECURITY-HARDENING.md) — scan-path hardening
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup and the docs-in-sync rule

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).
