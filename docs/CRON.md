# Aegis cron setup

Use the wrapper at `deploy/cron/aegis-scan.sh` if you want scheduled, headless scans. It is ordinary OS cron; Aegis does not ship a daemon.

## What the wrapper actually runs

For each target it invokes:

```bash
$AEGIS_BIN scan --target "<path-or-url>"
```

and, if the targets file has a `,scanners` suffix, appends `--scanners "<list>"`.

It does **not** pass `--no-catalog` or `--json`. A successful scan therefore writes the normal catalog under `$AEGIS_HOME/<repo>/<YYYY-MM-DD>/<HHMMSS>/` (`report.json`, `report.html`, `report.sarif`, `summary.json`). The date and `HHMMSS` segments are **UTC**, the same as an interactive `aegis scan`.

`--scanners` is an allowlist over every tool and built-in family: `semgrep`, `trivy`, `trufflehog`, `zizmor`, `gitleaks`, `njsscan`, `custom-patterns`, `gitleaks-replacement`, `path-traversal`, `hardcoded-ip`, `weak-crypto`, `network-exposure`, `agent-config`. An unknown name makes that scan exit 2 (usage error). Without a suffix, every installed tool and every enabled built-in family runs. See the [README](../README.md#rules-configuration-aegis-rulesjson).

The wrapper also:

- Accepts one or more `--target` arguments, and/or reads targets from `--config <file>`
- Logs to `$AEGIS_HOME/cron.log` with timestamps and exit codes
- Prevents overlapping runs with `flock` on `$AEGIS_HOME/cron.lock` (a second instance exits 1 with `Another instance is still running - exiting`)
- Optionally runs `$AEGIS_NOTIFY_CMD` after the batch

## Installation

```bash
mkdir -p -m 700 ~/.aegis   # Aegis refuses a catalog other users can read
cp deploy/cron/aegis-scan.sh ~/.aegis/
chmod +x ~/.aegis/aegis-scan.sh

cp deploy/cron/targets.conf.sample ~/.aegis/targets.conf
# Edit ~/.aegis/targets.conf
# Format: <path>[,scanner,scanner...]
# Example:
#   ~/projects/my-app
#   ~/projects/api,semgrep,trivy,trufflehog

crontab -e
# Example: nightly at 02:30 local time for cron, catalog folders still UTC
# 30 2 * * *  ~/.aegis/aegis-scan.sh --config ~/.aegis/targets.conf >> ~/.aegis/cron.log 2>&1
```

`deploy/cron/crontab.sample` is the same one-line job, with a placeholder path.

Build the CLI (or point `AEGIS_BIN` at `bun src/cli/index.ts`) before the first run: the default `AEGIS_BIN` expects `dist/cli/index.js`.

## Configuration

### Environment variables

- `AEGIS_HOME`: catalog and cron log/lock root (default `$HOME/.aegis`)
- `AEGIS_BIN`: command used to invoke Aegis. Default in the script is `bun $HOME/projects/aegis-security-agent/dist/cli/index.js`. Override for a different clone path, `bun /path/to/src/cli/index.ts`, or a global `aegis` after 1.0.0 (`AEGIS_BIN=aegis`).
- `AEGIS_NOTIFY_CMD`: optional command run after the batch, with two arguments:
  1. Highest exit code across the scans in the batch: `0` = every scan ran; `2` = at least one scan rejected its arguments (for example an unknown scanner name in a targets line); `3` = at least one scan could not run. Findings never change the scan exit code. The wrapper's own argument errors (unknown option, missing config file, no targets) exit before the notify command runs, so they never reach it.
  2. Number of targets in this batch

Example: notify only when a scan could not run, and inspect findings yourself by reading the latest `summary.json` under `$AEGIS_HOME/<repo>/<date>/<run>/`:

```bash
#!/usr/bin/env bash
EXIT_CODE=$1
TARGET_COUNT=$2
if [[ $EXIT_CODE -ne 0 ]]; then
  echo "Aegis scan error (exit $EXIT_CODE) on $TARGET_COUNT target(s)" >&2
fi
```

`chmod +x` the script and set `AEGIS_NOTIFY_CMD=$HOME/.aegis/notify-aegis.sh` in the crontab environment.

Git URL targets still need the same trust model as the CLI: `aegis scan` refuses a remote URL without `--allow-untrusted`. The wrapper does not add that flag, so a git URL in the targets file fails with exit 3 until you change the wrapper or scan those remotes some other way. The wrapper is unchanged.

## Log rotation

The wrapper always appends to `$AEGIS_HOME/cron.log`. It does not rotate that file. Rotate it with logrotate or a manual move, for example:

```bash
mv ~/.aegis/cron.log ~/.aegis/cron.log.$(date +%Y%m%d)
gzip ~/.aegis/cron.log.$(date +%Y%m%d)
touch ~/.aegis/cron.log
chmod 600 ~/.aegis/cron.log
```

## Testing

```bash
~/.aegis/aegis-scan.sh --target ~/projects/aegis-security-agent
~/.aegis/aegis-scan.sh --config ~/.aegis/targets.conf

# Overlap protection
~/.aegis/aegis-scan.sh --target ~/projects/aegis-security-agent &
~/.aegis/aegis-scan.sh --target ~/projects/aegis-security-agent
# Second instance should exit with "Another instance is still running - exiting"
```

## Troubleshooting

### `command not found` / cannot start Aegis

The default `AEGIS_BIN` is `bun $HOME/projects/aegis-security-agent/dist/cli/index.js`. Point it at your clone, run `bun run build` first, or set `AEGIS_BIN` to a runner that exists.

### Permission denied on the log file

`~/.aegis` must be writable by the cron user. The catalog uses `0700` / `0600`, and Aegis refuses to write into a directory with other files in it that other users can read. If you created `~/.aegis` with plain `mkdir`, run `chmod 700 ~/.aegis`.

### Scanner skipped / `DEGRADED`

A tool that is not installed shows as `skipped (not installed)`; one that timed out or crashed shows as `DEGRADED` with its error in `report.json` and the HTML. Install the tools with `aegis tools install` (or the [README](../README.md#quick-start) commands) and make sure the cron environment has the same `PATH` as your interactive shell (tools installed by `aegis tools install` are found under `$AEGIS_HOME/bin` without `PATH`, including Semgrep and zizmor in `$AEGIS_HOME/bin/python/bin`; copies installed elsewhere, such as `~/.local/bin`, need `PATH`).

### No output in the log

Confirm the cron daemon is running and the crontab entry was saved. On many Linux systems: `systemctl status cron` and `/var/log/syslog` or `/var/log/cron`.

## Security notes

- The wrapper runs as the user who installed the cron job. A dedicated unprivileged user is reasonable.
- `flock` prevents concurrent batches.
- Catalog directories are `0700` and report files `0600`, because reports can contain vulnerability detail. They must not be world-readable.

## Customization

Place an `aegis-rules.json` in a **local** target root to disable tools or built-in families or set `exclude_paths` (see [README](../README.md#rules-configuration-aegis-rulesjson)). A file in a cloned remote is ignored.

`--no-catalog` and `--json` are CLI flags you can add if you edit the wrapper yourself; they are not the default.
