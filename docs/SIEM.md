# SIEM and machine-readable output

> **Legacy for the event log.** The `aegis/v1` NDJSON audit trail documented here is still defined in `src/events/types.ts`, and `aegis report` can still convert a file of those events to SARIF. **`aegis scan` does not write this log.** Nothing in the current scan path calls `emitEvent()`. Treat shipper configs for `.aegis/audit.jsonl` as useful only if you still have a file from an older Aegis, or a tool of your own that writes the schema.

## What to ingest today

For a current scan, use the catalog (paths are **UTC**):

| Artifact | Path | Use |
|----------|------|-----|
| SARIF 2.1.0 | `$AEGIS_HOME/<repo>/<YYYY-MM-DD>/<HHMMSS>/report.sarif` | Code-scanning / SIEM tools that already speak SARIF |
| `summary.json` | same directory | Repo, commit, severity counts, degraded scanner list. No `verdict` field. |
| `--json` | stdout from `aegis scan --json` | Summary plus the `findings` array |

Override the catalog root with `AEGIS_HOME` (default `~/.aegis`).

`aegis report` reads `.aegis/audit.jsonl` under the current working directory (or `--input`) and writes SARIF to stdout or `--output`. A missing file produces an empty SARIF and exit 0. See [CLI.md](CLI.md#aegis-report).

A 1.0 merged schema (`aegis/v2` with CWE / OWASP fields) is planned and is not emitted today.

## Legacy `aegis/v1` schema

Each line of an old audit log is one JSON object:

| Field | Type | Description |
|-------|------|-------------|
| `schema` | string | Always `aegis/v1` |
| `id` | string | UUID |
| `ts` | string | ISO 8601 timestamp |
| `source` | string | `plugin`, `hook`, `agent`, or `cli` (plugin/hook sources are from removed features) |
| `kind` | string | e.g. `policy.match`, `scanner.finding`, `scanner.summary`, `session.start` |
| `severity` | string | `critical`, `high`, `medium`, `low`, or `info` |
| `subject` | string | Primary object (path or command) |
| `outcome` | string | `allow`, `warn`, `block`, or `skip` (`block` is leftover; Aegis no longer blocks) |
| `message` | string | Human-readable summary |
| `evidence` | object | Optional supporting data |
| `policy` | object | Optional; leftover from the removed policy file |
| `correlation` | object | Optional `sessionId` / `toolCall` |
| `degraded` | boolean | Optional |

The type `AegisEvent` and helper `createEvent()` still exist for tests and for `aegis report`. Kinds such as `policy.match`, `env.redaction`, `permission.warning` and `install.warning` are not produced by `aegis scan`.

## Historical shipper examples

These assume a file at `${PROJECT_ROOT}/.aegis/audit.jsonl`, which **current scans do not create**. They are kept so an existing log can still be shipped.

### Vector → Splunk HEC

```toml
[sources.aegis_audit]
type = "file"
include = ["${PROJECT_ROOT}/.aegis/audit.jsonl"]
read_from = "beginning"

[transforms.parse_aegis]
type = "remap"
inputs = ["aegis_audit"]
source = ". = parse_json!(.message)"

[sinks.splunk_hec]
type = "splunk_hec"
inputs = ["parse_aegis"]
uri = "https://http-inputs.splunk.example:8088"
token = "${SPLUNK_HEC_TOKEN}"
```

### filebeat

```yaml
filebeat.inputs:
  - type: log
    enabled: true
    paths:
      - ${PROJECT_ROOT}/.aegis/audit.jsonl
    json.keys_under_root: true
    json.add_error_key: true
```

Prefer ingesting `report.sarif` or `summary.json` for new deployments.
