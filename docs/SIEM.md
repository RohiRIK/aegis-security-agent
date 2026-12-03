# SIEM and machine-readable output

Every catalogued scan has machine-readable files next to the HTML report (paths are **UTC**):

| Artifact | Path | Use |
|----------|------|-----|
| `report.json` | `$AEGIS_HOME/<repo>/<YYYY-MM-DD>/<HHMMSS>/report.json` | Canonical `aegis/v2` report: every finding (de-duplicated, with CWE ids and contributing tools) plus per-tool status. See [SCHEMA.md](SCHEMA.md) |
| SARIF 2.1.0 | same directory, `report.sarif` | Code-scanning / SIEM tools that already speak SARIF. One run per tool; Aegis severity in `properties.severity` and `security-severity` |
| `summary.json` | same directory | Repo, commit, severity counts, totals, per-tool counts (`byTool`) and status, degraded / skipped / disabled tools. No `verdict` field |
| `--json` | stdout from `aegis scan --json` | The same `aegis/v2` document as `report.json` |

Override the catalog root with `AEGIS_HOME` (default `~/.aegis`). `aegis report <run> --format json|sarif` prints either file again for any catalogued run (see [CLI.md](CLI.md#aegis-report---help)).

None of these contain plaintext secrets. Consumers that fail a pipeline on severity counts should also check `degraded` (tools that timed out or crashed) and `skipped` (tools not installed), because those tools contributed no findings.

## Removed: the `aegis/v1` event log

Earlier versions defined an `aegis/v1` NDJSON audit log (`.aegis/audit.jsonl`) and `aegis report` converted it to SARIF. `aegis scan` never wrote that log after the hooks were cut, and the event model (`src/events/`) and the converter are now removed. Use `report.json` instead.

## Shipping to a SIEM

`report.json` is pretty-printed JSON, not NDJSON. Most line-based shippers (Vector, Filebeat, Fluent Bit) are simplest to point at an NDJSON file, so flatten each new run first, for example one event per finding:

```bash
# newest catalogued run (by file time)
run="$(dirname "$(ls -t "${AEGIS_HOME:-$HOME/.aegis}"/*/*/*/report.json | head -n1)")"
jq -c --arg run "$run" '. as $r | .findings[] | . + {repo: $r.repo, commit: $r.commit, startedAt: $r.startedAt, run: $run}' \
  "$run/report.json" >> /var/log/aegis/findings.ndjson
```

Then configure your shipper's file input on `findings.ndjson` with JSON parsing. The catalog files are `0600`, so the step must run as the scanning user. For SARIF-aware tools, upload `report.sarif` instead.
