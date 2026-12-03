<p align="center">
  <img src="assets/logo.svg" alt="Aegis Security Agent" width="128" height="128" />
</p>

# Aegis Security Agent

Aegis is a scan-and-report orchestrator. It runs security CLI tools together, collects their findings into one HTML / SARIF / JSON report, and never blocks, gates or approves anything.

**Today** it coordinates Semgrep, Trivy and TruffleHog, plus five built-in regex scanner families, and will also run Gitleaks or njsscan if they are already on your `PATH`. Results are cataloged under `~/.aegis`. There is no server, no daemon and no container runtime.

**Planned for 1.0.0** (not in this tree yet): a merged finding schema with de-duplication and OWASP / CWE mapping, zizmor wired into the scan, `aegis tools install` for a bare install, TruffleHog verification off by default, and a slim Claude Code plugin (skills + a scan command). Do not treat those as available today.

The package version in this repository is **0.3.0**, which has not been published. npm latest is **0.2.1** (published 2026-05-09) and **does not include `aegis scan`**. Install from source until 1.0.0 is on npm.

[![npm version](https://img.shields.io/npm/v/aegis-security-agent.svg)](https://www.npmjs.com/package/aegis-security-agent)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Runtime: Bun](https://img.shields.io/badge/runtime-Bun-f9f1e1)](https://bun.sh)

---

## Quick start (from source, today)

Requires [Bun](https://bun.sh) 1.4.5 or newer. The `aegis` bin is `bin/aegis.ts` (shebang `#!/usr/bin/env bun`).

### macOS

```bash
brew install bun semgrep trivy trufflehog zizmor

git clone https://github.com/RohiRIK/aegis-security-agent.git
cd aegis-security-agent
bun install

# Optional: also provision scanners via Aegis. On a Mac this prefers Homebrew
# (latest formulae), and only falls back to the sha256-pinned archives if brew
# is missing or fails. zizmor is not installed by this command and is not
# wired into `aegis scan` yet.
bun src/cli/index.ts tools install --all

bun src/cli/index.ts scan .
```

After a build, `bun bin/aegis.ts scan .` also works (`bin/aegis.ts` loads `dist/cli/index.js`).

### Linux

```bash
curl -fsSL https://bun.sh/install | bash
export PATH="$HOME/.bun/bin:$HOME/.local/bin:$PATH"

# Manifest pins today: Semgrep 1.158.0. uv or pipx both work.
uv tool install semgrep==1.158.0
# or: pipx install semgrep==1.158.0

# zizmor is not in `aegis tools install` or `aegis scan` yet (planned for 1.0).
# Install it yourself if you want to run it standalone.
uv tool install zizmor==1.33.1

git clone https://github.com/RohiRIK/aegis-security-agent.git
cd aegis-security-agent
bun install

# sha256-pinned Trivy 0.70.0 and TruffleHog 3.95.2 into ~/.aegis/bin
# (Semgrep is a no-op if the pinned version is already on PATH)
bun src/cli/index.ts tools install --all

bun src/cli/index.ts scan .
```

`aegis tools install` with no flags exits 1 and prints `Specify --tool=<name> or --all`. Use `--all` or `--tool=<name>`.

### After 1.0.0 is on npm

```bash
npm i -g aegis-security-agent
aegis tools install --all
aegis scan .
```

Until then, do not use `npm i -g aegis-security-agent` or `bunx aegis-security-agent` for this flow.

---

## What a scan does today

`aegis scan` (default target: the current directory) runs, in parallel:

| Tool | Role today | If missing |
|------|------------|------------|
| **Semgrep** | SAST with registry packs `p/security-audit` and `p/secrets`. Only `ERROR`-severity results are kept. | Recorded as **degraded**; the scan still runs |
| **Trivy** | `trivy fs --scanners vuln --severity HIGH,CRITICAL` (lockfile CVEs only; misconfig is not enabled) | **degraded** |
| **TruffleHog** | `trufflehog filesystem --json`. Verified hits are CRITICAL, pattern hits HIGH. **Verification is on** (candidate secrets may be sent to the provider). The binary may also self-update. Both will change in 1.0: verification off by default, and `--no-update`. | **degraded** |
| **Built-in families** (always available) | 87 regex rules in five families: `custom-patterns` (28), `gitleaks-replacement` (31), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15). Matched secret values are not written into findings, reports or logs. | n/a |
| **Gitleaks**, **njsscan** (optional) | Run only if the binary is already on `PATH`. Absence is **skipped**, not degraded. Not installed by `aegis tools`. | skipped |
| **zizmor** | **Not wired.** Planned for 1.0. | n/a |

Findings from every scanner that ran are concatenated into one report. There is **no de-duplication** and **no OWASP / CWE mapping** yet (planned for 1.0).

A successful run writes, unless you pass `--no-catalog`:

```
~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/
  report.html      # self-contained HTML (heatmap, scanner cards, fix guidance, dark mode)
  report.sarif     # SARIF 2.1.0
  summary.json     # repo, commit, severity counts, degraded scanners
```

The `<YYYY-MM-DD>` and `<HHMMSS>` path segments are **UTC** (`Date.toISOString()`), not the local timezone. Override the catalog root with `AEGIS_HOME`. Directories are `0700` and files `0600`. `--out <file>` also writes the HTML to a path you choose. `--json` prints the summary plus the findings array on stdout.

```bash
# Local path (also accepted as a positional argument)
bun src/cli/index.ts scan --target ~/projects/my-app

# Sample stderr:
# [AEGIS] Scan complete — my-app (a3f2c1d) C:0 H:0 M:0 L:0 I:0
# [AEGIS] Report cataloged at ~/.aegis/my-app/2026-07-24/142530

# Untrusted git URL: shallow clone (--depth 1) into a 0700 temp dir,
# size-guarded (default 2048 MB), cleaned up afterwards.
bun src/cli/index.ts scan --target https://github.com/example/repo.git --allow-untrusted
```

**Exit codes:** `0` = the scan ran (whatever it found); `3` = it could not run (bad target, clone failure, runtime error); `1` = unknown command. Aegis does not gate on findings. To fail a pipeline on severity, read `summary.json` or the SARIF yourself.

A missing Semgrep, Trivy or TruffleHog is listed as `DEGRADED: <scanner>` in the summary; results for that tool are empty, not silently skipped.

Full command reference: [`docs/CLI.md`](docs/CLI.md). Tool licences, network behaviour and install details: [`docs/TOOLS.md`](docs/TOOLS.md).

---

## Rules configuration (`aegis-rules.json`)

For a **local** target, Aegis reads `aegis-rules.json` at the scan root if present. A cloned git URL is untrusted, so that file is ignored and defaults apply.

The parser accepts this shape (unknown keys are ignored):

```json
{
  "scanners": {
    "custom-patterns": { "enabled": true, "severity": "high" },
    "gitleaks-replacement": { "enabled": true, "entropy_threshold": 4.5, "severity": "high" },
    "path-traversal": { "enabled": true, "severity": "critical" },
    "hardcoded-ip": { "enabled": false, "severity": "medium" },
    "weak-crypto": { "enabled": true, "severity": "high" }
  },
  "exclude_paths": ["node_modules/**", ".git/**", "dist/**", "*.min.js", "vendor/**"]
}
```

| Field | Purpose |
|---|---|
| `scanners.<name>.enabled` | `false` disables that built-in family (overridable with `--scanner-enable-all`) |
| `scanners.<name>.severity` | Forces all findings from that family to a fixed severity |
| `scanners.<name>.entropy_threshold` | Overrides the Shannon entropy gate on rules that already have one |
| `exclude_paths` | Gitignore-style globs. Applied to the built-in walk, and used to drop matching findings from every scanner |

**Known mismatch:** the `aegis-rules.json` checked into this repository still uses a `custom_scanners` key. The parser only reads `scanners`, so those per-scanner settings are not applied today. Top-level `exclude_paths` in that file *are* read. Fixing the key is deferred.

`--scanners`, `--scanner-disable` and `--scanner-enable-all` work, but **only for the five built-in families**. Semgrep, Trivy, TruffleHog, Gitleaks and njsscan always run (or skip, if an optional binary is absent) regardless of those flags. The flags are implemented but not listed in `aegis scan --help`.

---

## Scheduled scans

An optional wrapper, `deploy/cron/aegis-scan.sh`, runs `aegis scan --target` for each configured path or git URL and writes the usual catalog. See [`docs/CRON.md`](docs/CRON.md).

---

## Planned for 1.0.0

These are approved direction, not current behaviour:

- Merged finding schema (`aegis/v2`), de-duplication, and OWASP / CWE mapping in the report
- zizmor as a core GitHub Actions scanner; broader Semgrep packs and Trivy misconfig, in later slices
- TruffleHog `--no-verification` and `--no-update` by default
- `aegis tools install` accepted with no flags (same as `--all`)
- A slim Claude Code plugin (skills + a scan command) listed only in this repo's `marketplace.json`. After that slice, install will look like `/plugin marketplace add RohiRIK/aegis-security-agent` then `/plugin install aegis@<marketplace-name>`. Those commands do not work today; there is no `.claude-plugin/` in the tree. Cursor skill loading may work later; slash-command parity is untested.
- Commands such as `aegis report <run> --format html|md|sarif|json`, `aegis explain` and `aegis rules update` are planned. Today's `aegis report` only converts a legacy `.aegis/audit.jsonl` file to SARIF; `aegis scan` does not write that log.

---

## Documentation

- [`docs/README.md`](docs/README.md) — index
- [`docs/CLI.md`](docs/CLI.md) — command reference, matching the CLI as it is today
- [`docs/TOOLS.md`](docs/TOOLS.md) — scanners, licences, network use, install, optional pre-commit snippet
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — package layout, provisioner, catalog, release pipeline
- [`docs/CRON.md`](docs/CRON.md) — scheduled scans
- [`docs/SIEM.md`](docs/SIEM.md) — legacy `aegis/v1` audit-log schema (not written by `aegis scan`)
- [`docs/SECURITY-HARDENING.md`](docs/SECURITY-HARDENING.md) — scan-path hardening
- [`CONTRIBUTING.md`](CONTRIBUTING.md) — development setup and the docs-in-sync rule

---

## Contributing

See [`CONTRIBUTING.md`](CONTRIBUTING.md).
