# Report schema (`aegis/v2`)

`aegis scan` builds one canonical document per run. It is written to `report.json` in the catalog run directory, printed by `aegis scan --json`, and is what `aegis report <run>` re-renders as Markdown, HTML or SARIF. Source: `src/report/document.ts`, `src/core/findings.ts`, `src/core/dedupe.ts`.

No field ever holds a plaintext secret. Secret scanners hash the matched value (sha256) in memory so duplicates can be merged; the hash is dropped before anything is written.

## Document

| Field | Type | Meaning |
|-------|------|---------|
| `schema` | `"aegis/v2"` | Schema id |
| `aegisVersion` | string | `package.json` version that produced the run |
| `repo` | string | Repo identity (directory name, or `org/repo`-derived name for a git URL) |
| `target` | string | Absolute path that was scanned |
| `commit` | string | Short `HEAD` sha, or `no-git` |
| `date` | string | UTC date `YYYY-MM-DD` |
| `startedAt` | string | ISO-8601 UTC start time |
| `durationMs` | number | Wall-clock time for the whole scan |
| `filesScanned` | number | Files read by the built-in walker |
| `counts` | object | `{ critical, high, medium, low, info }` after de-duplication |
| `rawFindingCount` | number | Findings before cross-tool de-duplication |
| `degraded` | string[] | Tools that timed out or crashed |
| `skipped` | string[] | Tools skipped because they are not installed |
| `tools` | object[] | One entry per tool and built-in family, see below |
| `findings` | object[] | De-duplicated findings, see below |

### `tools[]`

| Field | Type | Meaning |
|-------|------|---------|
| `name` | string | `semgrep`, `trivy`, `trufflehog`, `gitleaks`, `njsscan`, or a built-in family |
| `version` | string | Tool version (`builtin` for the regex families, `not installed`, or `—` when disabled) |
| `status` | string | `ok`, `cached`, `timeout`, `error`, or `skipped` |
| `durationMs` | number | Run time for this tool |
| `detail` | string | What the tool was configured to do (rule packs, flags, verification on/off) |
| `ruleCount` | number? | Built-in families only |
| `installHint` | string? | Set when `skipped` because the tool is not installed |
| `error` | string? | Set on `timeout` / `error`: exit code and the last lines of stderr |

### `findings[]`

| Field | Type | Meaning |
|-------|------|---------|
| `tool` | string | Primary tool: the one whose hit was kept when duplicates merged (the worst severity) |
| `ruleId` | string | Rule id, prefixed by tool for external SAST/secret tools (`semgrep/…`, `trufflehog/…`); a CVE / GHSA id for Trivy |
| `title` | string | Short description from the tool |
| `severity` | string | `critical`, `high`, `medium`, `low` or `info` |
| `file` | string? | Path relative to the scan root (for Trivy: the lockfile) |
| `line` | number? | 1-based start line, when the tool reports one |
| `cwe` | string[] | `CWE-<n>` ids from the tool's own metadata (Semgrep rule metadata, Trivy advisories, njsscan), `CWE-798` for secret hits. Empty when the tool gives none. A mapping table for the built-in rules lands in a later slice |
| `owasp` | string[] | OWASP labels as the tool reported them (Semgrep metadata today). Normalisation to OWASP 2021 lands in a later slice |
| `fix` | string? | Remediation text from the tool or rule, when there is one |
| `fingerprint` | string | 12 hex chars: a hash of the tool, rule id and **repo-relative** path and line (Trivy: package, installed version and lockfile). It does not depend on where the tree is checked out, and TruffleHog's `verified` flag is not part of it, so `--verify-secrets` does not change it. Stable across runs for the same tool, rule and location |
| `tools` | string[] | Every tool that reported this finding, sorted |
| `package` | string? | `name@installedVersion` for dependency findings |

## De-duplication

After paths are made root-relative and `exclude_paths` is applied, findings from **different** tools merge when all of these hold:

1. same `file`, and
2. both have a line within ±2 of each other, or neither has a line, and
3. if both carry a secret hash: the hashes are equal (same credential); otherwise, if both have CWE ids: they share one; otherwise the `ruleId`s are equal (for line-less dependency findings, the `package` must match too).

Two findings from the **same** tool are never merged (the tool already de-duplicates its own output); an exact repeat (same tool and fingerprint) is dropped. Findings are sorted first (severity, file, line, tool, rule), so the result does not depend on the order tools finished in. The merged finding keeps the first (worst) member as `tool`, and takes the union of `tools`, `cwe` and `owasp` and the first `fix` available.

## `summary.json`

Small companion file in each run directory: `schema`, `repo`, `target`, `date`, `commit`, `findings` (severity counts), `total`, `rawFindingCount`, `degraded`, `skipped`.

## SARIF

`report.sarif` (and `aegis report <run> --format sarif`) is SARIF 2.1.0 with one result per de-duplicated finding. Each result has `fingerprints["aegis/v2"]` and `partialFingerprints["aegis/v2"]` (both the finding's fingerprint; GitHub code scanning matches alerts between uploads by `partialFingerprints`) and `properties.tools`, plus `properties.cwe`, `properties.owasp` and `properties.package` when set. Each rule carries its CWE ids as `properties.tags`.
