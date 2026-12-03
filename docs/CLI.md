# CLI reference

This matches the CLI in this tree (package version 0.3.0, unpublished). Help text is taken from `aegis --help`, `aegis scan --help` and the `aegis tools` usage string. Flags that work but are missing from `--help` are called out. ANSI colours are omitted.

The binary is `bin/aegis.ts` (shebang `#!/usr/bin/env bun`) and loads `dist/cli/index.js`, so either run `bun src/cli/index.ts …` from a clone or build first and use `bun bin/aegis.ts …` / a global `aegis` after 1.0.0.

## `aegis --help`

```
  Usage
    aegis <command> [flags]

  Commands
    scan     Scan a directory or git URL → HTML/SARIF reports (findings only, never blocks)
    tools    Install, check, or remove scanner binaries
    report   Generate a SARIF report from an audit log
    status   Show scanner tool status
    help     Show this help
```

`aegis` with no arguments prints the same help and exits 0. An unknown command prints an error, tells you to run `aegis help`, and exits 1.

`aegis status` is an alias of `aegis tools status`.

## `aegis scan --help`

```
  Usage
    aegis scan [options]

  Options
    --target, -t <path|git-url>  Target to scan (default: current directory)
    --branch <name>              Git branch to check out (git URLs only)
    --subpath <dir>              Limit scan to a subdirectory within the target
    --allow-untrusted            Allow scanning untrusted git URLs (shallow clone to tmp)
    --max-repo-size-mb <N>       Max size for cloned repos in MB (default: 2048)
    --out, -o <file>             Write the HTML report to this file
    --no-catalog                 Skip saving report to the ~/.aegis catalog
    --json                       Print the findings summary as JSON
    --help, -h                   Show this help
```

A positional non-flag argument is also accepted as the target (same as `--target`).

### Scan flags that work but are not in `--help`

These are parsed in `src/cli/scan.ts` and apply **only to the five built-in scanner families**. They do not start or stop Semgrep, Trivy, TruffleHog, Gitleaks or njsscan.

| Flag | Effect |
|------|--------|
| `--scanners <X,Y>` | Allowlist: run only these built-in families |
| `--scanner-disable <X,Y>` | Disable these built-in families |
| `--scanner-enable-all` | Enable every built-in family, overriding `enabled: false` in `aegis-rules.json` |

Precedence: `--scanner-enable-all` > `--scanners` > `--scanner-disable` > config `enabled` > default on.

### Scan behaviour

- Local path: used in place. The target is `realpath`'d. `aegis-rules.json` at the target root is honoured (see [README](../README.md#rules-configuration-aegis-rulesjson)).
- Git URL (`http(s)`, `git://`, `ssh://`, or `git@host:path`): refused unless `--allow-untrusted`. Then a shallow clone (`--depth 1`) into a `0700` temp directory, optional `--branch` / `--subpath` (confined to the clone root), size check after clone (default 2048 MB), cleanup in `finally`, plus a sweep of `aegis-clone-*` temp dirs older than 24 hours. The clone's own `aegis-rules.json` is ignored.
- Catalog (unless `--no-catalog`): `~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/` containing `report.html`, `report.sarif` and `summary.json`. The date and `HHMMSS` segments are **UTC**. Override the root with `AEGIS_HOME`.
- `--json` writes a JSON object with the summary fields plus `findings` and `counts` to stdout. The human summary goes to stderr when `--json` is not set.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | The scan ran, including when it found issues |
| 3 | The scan could not run (bad target, clone failure, size guard, runtime error) |
| 1 | Unknown top-level command (not a scan failure) |

There is no verdict exit code and no `--fail-on`.

## `aegis tools`

There is no `aegis tools --help`. An unknown subcommand prints this usage and exits 1:

```
  Usage
    aegis tools <subcommand> [flags]

  Subcommands
    install  Install scanner binaries
    status   Show scanner status
    remove   Remove a scanner binary

  Flags
    --tool=<name>  Target scanner: trivy | trufflehog | semgrep
    --all          Apply to all scanners
    --ci           Non-interactive CI mode
```

`aegis tools` with no subcommand runs `status` and exits 0.

| Command | Notes |
|---------|--------|
| `aegis tools install --all` | Installs Trivy, TruffleHog and Semgrep. zizmor, Gitleaks and njsscan are not included. |
| `aegis tools install --tool=<name>` | One of `trivy`, `trufflehog`, `semgrep`. |
| `aegis tools install` (no flags) | Exits 1: `Specify --tool=<name> or --all`. A bare install (implied `--all`) is planned for 1.0. |
| `aegis tools status` | Table of state, version and path. States include `installed`, `system`, `outdated`, `not_installed`. |
| `aegis tools remove --tool=<name>` | Removes a provisioned binary. Exits 1 if `--tool` is missing. |

On macOS, install prefers Homebrew when `brew` is on `PATH`, and only then falls back to the sha256-pinned archives in `scanners-manifest.json` (or pipx/uv for Semgrep). That means a Mac may get brew's latest, not the manifest pins. Auto-update of provisioned tools is opt-in via `AEGIS_TOOLS_AUTO_UPDATE=1`.

## `aegis report`

There is no `aegis report --help`. Passing `--help` is not treated as help: the command looks for an audit log instead.

It reads newline-delimited `aegis/v1` events and prints SARIF 2.1.0 (the only `--format` value). Default input: `.aegis/audit.jsonl` under the current working directory. A missing file yields an empty SARIF and exit 0.

| Flag | Effect |
|------|--------|
| `--format sarif` | Only `sarif` is supported. Any other value is warned and still emitted as SARIF. |
| `--input`, `-i <file>` | Audit log path |
| `--output`, `-o <file>` | Write SARIF to this path instead of stdout |

**`aegis scan` does not write this audit log.** The command remains so an existing `.aegis/audit.jsonl` can still be converted. Current scan output is the catalog (HTML, SARIF, `summary.json`) and optional `--json`. See [SIEM.md](SIEM.md).

Planned for 1.0: `aegis report <run> --format html|md|sarif|json` against a catalogued scan.

## Environment variables

| Variable | Effect |
|----------|--------|
| `AEGIS_HOME` | Catalog root (default `~/.aegis`) |
| `AEGIS_TOOLS_DIR` | Provisioned binary root (default `~/.aegis/bin`) |
| `AEGIS_TOOLS_AUTO_UPDATE` | Set to `1` to allow the provisioner to auto-update tools |
| `AEGIS_BIN` | Used only by `deploy/cron/aegis-scan.sh`. Default: `bun $HOME/projects/aegis-security-agent/dist/cli/index.js` |
| `AEGIS_NOTIFY_CMD` | Used only by the cron wrapper. Command run after the batch, with the highest scan exit code and the target count |

## Planned commands (not implemented)

`explain <CWE|OWASP|rule>` and `rules update` are planned for 1.0 and are unknown commands today (exit 1).
