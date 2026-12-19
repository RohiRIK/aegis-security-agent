# Aegis for Hermes

Read a saved report with `aegis_report` or request a local project review with `aegis_scan`. The plugin registers two tools and a bundled skill. It has no background service, hooks, telemetry or credential store. It does not install Shield.

## Before enabling

Install Bun 1.4.5 or newer and the `aegis-security-agent` npm CLI separately. Run `aegis --version` in the environment Hermes uses. The plugin launches a local subprocess: `aegis_bin` takes precedence over `AEGIS_BIN`, then `aegis` on PATH. Use only a trusted executable. No API key is required.

Direct Git installation (independent of catalog approval):

```sh
hermes plugins install RohiRIK/aegis-security-agent/hermes-plugin --no-enable
hermes plugins enable aegis
```

## What leaves the machine

A scan reads local project files and saves reports under `~/.aegis` by default. External scanners can download rules and databases. Missing scanners reduce coverage. Report contents returned to Hermes may enter model context; use an appropriate provider and treat reports as sensitive. The plugin does not require an account. Read [scanner network behavior](https://github.com/RohiRIK/aegis-security-agent/blob/main/docs/TOOLS.md) before use.

To check setup without starting a scan, ask Hermes to read a specific saved report. If no report exists, expect a missing-report message.
