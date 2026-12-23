# Aegis for Hermes

Read a saved report with `aegis_report` or request a local project review with `aegis_scan`. The plugin registers two tools and a bundled skill. It has no background service, hooks, telemetry or credential store. It does not install Shield.

## Before enabling

Install Bun 1.4.5 or newer and the `aegis-security-agent` npm CLI separately. Run `aegis --version` in the environment Hermes uses. The plugin launches a local subprocess: `aegis_bin` takes precedence over `AEGIS_BIN`, then `aegis` on PATH. Use only a trusted executable, and give an absolute path: the CLI starts in a new empty folder, not in the project, so the project's `bunfig.toml` and `.env` are never loaded. No API key is required.

Direct Git installation (independent of catalog approval):

```sh
hermes plugins install RohiRIK/aegis-security-agent/hermes-plugin --no-enable
hermes plugins enable aegis
```

## Subprocess environment

The CLI receives only the following inherited variables when present: `PATH`, `HOME`, `USERPROFILE`, `SYSTEMROOT`, `TMPDIR`, `TMP`, `TEMP`, `LANG`, `LC_ALL`, `LC_CTYPE`, `AEGIS_HOME`, and `AEGIS_TOOLS_DIR`. Hermes reads `AEGIS_BIN` to select the executable but does not pass it to the child. Provider keys, GitHub tokens, proxy settings, and other environment overrides are not forwarded. This restricts what the subprocess inherits; it is not a filesystem or network sandbox.

## Scan scope and data handling

`aegis_scan` defaults to the Hermes session working directory (or the Hermes process directory if the session directory is unavailable). An explicit local path is resolved relative to that directory unless absolute, and can select a folder outside the workspace if Hermes has access to it. Scan only folders you intend Hermes to read. Remote Git URLs are refused. Reports are saved under `~/.aegis` by default, or under `AEGIS_HOME` if configured. External scanners can download rules and databases; missing scanners reduce coverage. Read [scanner network behavior](https://github.com/RohiRIK/aegis-security-agent/blob/main/docs/TOOLS.md) before use.

`aegis_scan` returns a summary. `aegis_report` reads an existing report rather than running a scan. Report findings can include file paths and excerpts from scanned files. Returned tool output may enter model context and be sent to the model provider configured in Hermes; only read reports you are comfortable exposing to that provider.

To check setup without starting a scan, ask Hermes to read a specific saved report. If no report exists, expect a missing-report message.
