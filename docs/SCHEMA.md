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
| `filesScanned` | number | Files read by the built-in walker. `0` with built-in families enabled means the walk found nothing to read: each family then carries a `warning` (see [CLI](CLI.md#scan-behaviour)) |
| `counts` | object | `{ critical, high, medium, low, info }` after de-duplication |
| `countsByTool` | object | Per tool name: `{ critical, high, medium, low, info, total, reported }`. `total` counts findings this tool is the primary for (the totals add up to `findings.length`); `reported` also counts findings it reported that merged under another tool. Every tool in `tools[]` appears, with zeros when it found nothing. Recomputed from `findings` when a `report.json` is loaded |
| `rawFindingCount` | number | Findings before cross-tool de-duplication |
| `degraded` | string[] | Tools that timed out or crashed |
| `skipped` | string[] | Tools skipped because they are not installed |
| `tools` | object[] | One entry per tool and built-in family, see below |
| `findings` | object[] | De-duplicated findings, see below |
| `coverage` | object? | What was and was not examined, see below. Additive: absent in reports written before it existed, and readers must not require it |
| `project` | object? | What the project is and what it publishes, each statement with its evidence, see below. Additive, like `coverage` |

### `project`

What the repository is and ships, read from its own files before findings are judged, and rendered as the **Project** section of the HTML and Markdown reports. Every statement carries `evidence`: `{ file, line?, text }`, the repo line it rests on (text trimmed to 120 characters, credential-shaped runs blanked). When the files do not say, the section says "not identified" instead of guessing. Read: the root `package.json`, `pyproject.toml`, `Cargo.toml`, `go.mod`, `Dockerfile`, Compose files, `action.yml`, a root `settings.json` that is Claude Code settings, `.claude-plugin/*.json`, and the `run:` / `uses:` steps and `permissions:` blocks of `.github/workflows/*`, plus any repo script a step runs.

| Field | Type | Meaning |
|-------|------|---------|
| `kinds` | object[] | `{ label, evidence }`: "Next.js web app", "CLI (`aegis`)", "Container image build (Dockerfile)", … |
| `ships` | object[] | `{ kind, name?, workflow, evidence }`, `kind` one of `npm`, `container`, `pypi`, `crates`, `github-release`. `name` only when the files name it (the image after resolving `${{ env.X }}`, or the npm package in the step's `working-directory`) |
| `notShipped` | object[] | `{ label, evidence }`, for example a root `package.json` with `"private": true` |
| `workflows` | object[] | `{ file, publishes, writePermissions, readOnly }` per workflow. `readOnly`: every job's token is declared and none is `write` |

A zizmor finding in a workflow that publishes gets `projectNote` naming what it publishes. In a `readOnly` workflow that publishes nothing, `zizmor/unpinned-uses` drops from high to medium, with `originalSeverity: "high"` and a `projectNote` saying why.

### `coverage`

The coverage statement, also rendered as the **Coverage** section of the HTML and Markdown reports and copied into `summary.json`.

| Field | Type | Meaning |
|-------|------|---------|
| `mode` | string | `full` (the whole target) or `diff` (only files changed versus `baseRef`, see [CLI](CLI.md#diff-mode---diff)) |
| `baseRef` | string? | Diff mode: the ref compared with, as given (`--diff=<ref>`) or detected (`origin/main`) |
| `mergeBase` | string? | Diff mode: full sha of the commit compared with (merge-base of `HEAD` and `baseRef`) |
| `changedFiles` | number? | Diff mode: changed, added and untracked files under the target (deleted files not counted) |
| `fallbackReason` | string? | Set when `--diff` was given but a diff was impossible (not a git work tree, no commits, no default branch, git URL target); `mode` is then `full` |
| `commitSha` | string? | Full `HEAD` sha; absent outside git |
| `dirty` | boolean? | `true` when the work tree had uncommitted or untracked changes, so the scanned files are not exactly `commitSha`; absent outside git |
| `builtinsRan` | boolean? | Whether any built-in rule family ran. Absent in older reports. When false, the counts from the built-in walker are not applicable and do not describe external scanners. |
| `filesScanned` | number | Files the built-in walker read (same as the top-level `filesScanned`). Not a total across scanners. |
| `excluded` | object | Files the built-in walker left out: `ignoreRules` (paths hidden by `exclude_paths`, `.aegisignore` or `.gitignore`; a hidden directory counts once), `oversized` (over 2 MiB), `binary` (binary extension or NUL byte), `other` (lockfiles, minified bundles, symlinks). `skippedDirs` counts vendored and build directories that were not walked (`node_modules`, `dist`, …; not `.git`), and `longLines` counts lines over 2000 characters, which the content rules skip; both are absent in older reports. In diff mode only changed files are counted |
| `toolsRun` | string[] | Tools and built-in families that ran and examined input: status not `skipped` and not `nothing-to-scan` (a `timeout` or `error` ran but is listed in `degraded`) |
| `toolsSkipped` | object[] | `{ name, reason }` for every skipped tool: `not installed (<hint>)`, `disabled by --scanner-disable`, `not selected: --scanners lists only …`, `disabled by the target's aegis-rules.json` (only when that file was honoured), or a `diff mode: …` reason |
| `toolsNothingToScan` | object[]? | `{ name, reason }` for every tool that ran but found no input of its kind (Trivy: no lockfile with packages and no IaC file; zizmor: no workflows). Absent in older reports |
| `targetConfig` | string? | Whether the target's `aegis-rules.json`, `.aegisignore` and `.gitignore` were read: `honoured`, `ignored-flag` (`--ignore-target-config`), `ignored-remote` (cloned git URL), `ignored`, or `invalid-rules` (the ignore files were read, but `aegis-rules.json` could not be used). Absent in older reports |
| `scannerSelection` | object? | `{ only, disabled, enableAll }` from `--scanners` / `--scanner-disable` / `--scanner-enable-all`, when any was given |
| `aegisVersion` | string? | Aegis version that produced the run |

### `tools[]`

| Field | Type | Meaning |
|-------|------|---------|
| `name` | string | `semgrep`, `trivy`, `trufflehog`, `zizmor`, `gitleaks`, `njsscan`, or a built-in family |
| `version` | string | Tool version (`builtin` for the regex families, `not installed`, or `—` when disabled) |
| `status` | string | `ok`, `nothing-to-scan` (ran, but found no input of its kind; `detail` says what was missing), `timeout`, `error`, or `skipped`. Reports from before 1.1.2 may also hold `cached` |
| `durationMs` | number | Run time for this tool |
| `detail` | string | What the tool was configured to do (rule packs, flags, verification on/off) |
| `ruleCount` | number? | Built-in families only |
| `installHint` | string? | Set when `skipped` because the tool is not installed |
| `error` | string? | Set on `timeout` / `error`: exit code and the last lines of stderr |
| `warning` | string? | Set when the tool ran but reported problems of its own, e.g. `semgrep reported 2 error(s) — PartialParsing in 2 file(s): …` (files Semgrep could only partly analyse). The status stays `ok`. Also set, including on a `skipped` tool, when the copy Aegis installed is older than the version it needs |

### `findings[]`

| Field | Type | Meaning |
|-------|------|---------|
| `tool` | string | Primary tool: the one whose hit was kept when duplicates merged (the worst severity) |
| `ruleId` | string | Rule id, prefixed by tool for external SAST/secret tools (`semgrep/…`, `trufflehog/…`); a CVE / GHSA id for Trivy |
| `title` | string | Short description from the tool |
| `severity` | string | `critical`, `high`, `medium`, `low` or `info`. Capped at `low` on test, example and docs paths (see `context`) |
| `file` | string? | Path relative to the scan root (for Trivy: the lockfile) |
| `line` | number? | 1-based start line, when the tool reports one |
| `cwe` | string[] | `CWE-<n>` ids from the tool's own metadata (Semgrep rule metadata, Trivy advisories, njsscan), a fixed id for some zizmor audits (see TOOLS.md), `CWE-798` for secret hits. Built-in rules take theirs from `src/core/rule-taxonomy.ts` (every built-in rule has at least one; `CWE-798` only for the secret family). Empty when an external tool gives none |
| `owasp` | string[] | OWASP labels as the tool reported them (Semgrep metadata), or for built-in rules the OWASP Top 10:2021 category from `src/core/rule-taxonomy.ts`, in Semgrep's format (`A03:2021 - Injection`). Otherwise derived from `cwe` with the OWASP Top 10:2021 CWE lists (`src/core/cwe-owasp.ts`); a Trivy dependency finding is `A06:2021 - Vulnerable and Outdated Components` first. Empty when no CWE maps to a category |
| `fix` | string? | Remediation text from the tool or rule, when there is one |
| `fingerprint` | string | 12 hex chars: a hash of the tool, rule id and **repo-relative** path and line (Trivy: package, installed version and lockfile). It does not depend on where the tree is checked out, and TruffleHog's `verified` flag is not part of it, so `--verify-secrets` does not change it. Stable across runs for the same tool, rule and location |
| `tools` | string[] | Every tool that reported this finding, sorted |
| `package` | string? | `name@installedVersion` for dependency findings |
| `packageName` | string? | Dependency findings (Trivy): the package name |
| `installedVersion` | string? | Dependency findings: the version in the lockfile |
| `fixedVersion` | string? | Dependency findings: the first fixed version(s), as Trivy reports them (may be a comma-separated list) |
| `context` | string? | `test` or `example` when `file` is on such a path (see [Path context](#path-context)) |
| `originalSeverity` | string? | The tool's or rule's severity before the path-context cap or a project-profile change; set only when one lowered it |
| `projectNote` | string? | What the project profile says about where the finding sits, e.g. "this workflow publishes the container image ghcr.io/x/y" |
| `confidence` | string? | `low` for a likely false positive or a test, example or docs path; `high` for exact evidence (a TruffleHog-verified secret, a Trivy match on an installed package version); otherwise the tool's own rating when it gives one (zizmor), else `medium`. Repetition across tools does not raise it |
| `likelyFalsePositive` | string? | Why a built-in hint thinks the finding is a false positive: SHA-1 in a WebSocket handshake, a DER public key (an extension manifest `key`), a storage-key prefix, or an address in an HTML `placeholder=`. The finding is still reported, with `confidence: "low"` |

## Path context

A finding whose `file` is a test, fixture, QA, benchmark, example or prose-document path is **kept**, marked with `context`, and its `severity` is capped at `low`; the severity it had is kept in `originalSeverity`. This applies to every tool (built-in rules, Semgrep, TruffleHog, Trivy, …), before de-duplication, so merged findings agree. Nothing is dropped because of its path; to drop a path use `exclude_paths` in `aegis-rules.json`.

| `context` | Paths (repo-relative, case-insensitive) |
|-----------|------------------------------------------|
| `test` | a `bench/`, `benches/`, `benchmark(s)/`, `test/`, `tests/`, `__tests__/`, `__mocks__/`, `__fixtures__/`, `__snapshots__/`, `fixture(s)/`, `spec(s)/`, `e2e/`, `testdata/`, `test-data/`, `mock(s)/` directory; `scripts/qa/`; files named `*.test.*`, `*.spec.*`, `*.snap`, `*.stories.*`, `*.e2e.*`, `*_test.*`, `test_*.py`, `*_spec.rb`, `conftest.py` |
| `example` | an `example(s)/` or `sample(s)/` directory (including `docs/examples/`); files named `*.example` / `*.sample` (optionally with a further extension, `config.sample.json`) |
| `docs` | a prose document: `*.md`, `*.mdx`, `*.markdown`, `*.rst`, `*.adoc` (not `.txt`). Documents describe commands (`rm -rf /`, `curl … \| sh`) rather than run them |

Every hit from the built-in secret family (`gitleaks-replacement`, including `private-key-block`) is a secret finding and carries `CWE-798` from the scan itself, so no path context can cap it.

A real credential committed to a fixture is still a leaked credential, which is why these findings stay in the report (at `low`) instead of disappearing. The one exception is a **secret in a prose document** (a hard-coded credential finding: CWE-798, from any tool): a token pasted into a README leaks whether or not the file is code, so it keeps its severity and gets no `docs` mark. A path that is both (`docs/examples/x.md`, `tests/fixtures/x.md`) takes the `example` / `test` mark. Source: `src/core/path-context.ts`.

Separately, a built-in **shell-command rule** (`shell-*`) skips a line that is only a comment (`//`, `/*`, ` * `, `#`, `<!--`) or a JSON prose field (`"comment":`, `"description":`), outside prose documents and outside a `"scripts"` object (in `package.json`, every value under `scripts` is a command, whatever its key is called): such a line cannot run, so a command it quotes is documentation. Prose documents are marked `docs` instead of skipped.

## De-duplication

After paths are made root-relative (POSIX separators, no `./` or `a/../` segments; a tool that reports the root's realpath, such as `/private/tmp/…` for `/tmp/…` on macOS, is handled too; a path outside the root stays absolute, normalised), `exclude_paths` is applied and path context is marked, findings from **different** tools merge when all of these hold:

1. same `file`, and
2. both have a line within ±2 of each other, or neither has a line, and
3. if both carry a secret hash: the hashes are equal (same credential; for a URL password, the built-in `basic-auth-in-url` rule and TruffleHog's `URI` detector both hash the password, so one credential in a connection URL is one finding); otherwise, if both have CWE ids: they share one; otherwise the `ruleId`s are equal (for line-less dependency findings, the `package` must match too).

Two findings from the **same** tool are never merged (the tool already de-duplicates its own output); an exact repeat (same tool and fingerprint) is dropped. Findings are sorted first (severity, file, line, tool, rule), so the result does not depend on the order tools finished in. The merged finding keeps the first (worst) member as `tool`, and takes the union of `tools`, `cwe` and `owasp` and the first `fix` available.

## `summary.json`

Small companion file in each run directory, for cron jobs and dashboards that should not parse `report.json`:

| Field | Meaning |
|-------|---------|
| `schema`, `aegisVersion`, `repo`, `target`, `date`, `startedAt`, `commit` | As in the document |
| `findings` | Severity counts after de-duplication |
| `total`, `rawFindingCount` | Findings after / before de-duplication |
| `byTool` | Per-tool counts, the same shape as `countsByTool` |
| `tools` | One entry per tool: `name`, `version`, `status`, plus `error`, `warning`, `installHint`, or `reason` (why a disabled tool was skipped) when set |
| `degraded` | Tools that timed out or crashed |
| `skipped` | Tools not installed |
| `disabled` | Tools turned off by `--scanners` / `--scanner-disable` / an honoured `aegis-rules.json` (`tools[].reason` says which) |
| `nothingToScan` | Tools that ran but found no input of their kind |
| `warnings` | Tools that ran but reported problems of their own (`tools[].warning`) |
| `coverage` | The document's `coverage` object, when present |

## SARIF

`report.sarif` (and `aegis report <run> --format sarif`) is SARIF 2.1.0 with **one run per tool**: `runs[].tool.driver.name` is the tool (`semgrep`, `trivy`, `trufflehog`, `zizmor`, `gitleaks`, `njsscan`, or a built-in family such as `gitleaks-replacement`), `driver.version` is that tool's version (`semanticVersion` too when it is semver; the built-ins carry the Aegis version and `driver.properties.builtin: true`), and `driver.properties.orchestrator` is `aegis-security-agent` with `orchestratorVersion`. A tool that ran and found nothing still gets a run with no results; a skipped tool gets none. Each run's `invocations[0]` has `executionSuccessful` (false for `timeout` / `error`), `startTimeUtc`, `properties.status` and `properties.durationMs`, and the tool's error or warning as `toolExecutionNotifications`. With no tools and no findings the log holds a single empty `aegis-security-agent` run.

There is one result per de-duplicated finding, in its primary tool's run. Each result has:

- `fingerprints["aegis/v2"]` and `partialFingerprints["aegis/v2"]` (both the finding's fingerprint; GitHub code scanning matches alerts between uploads by `partialFingerprints`);
- `locations[0].physicalLocation.artifactLocation.uri` repo-relative with `uriBaseId: "%SRCROOT%"` (for Trivy: the lockfile, with no `region`); the scan root itself is `.`; an absolute path outside the scan root is a `file://` URI without a base (intentionally — it is never rewritten as `../…`);
- `properties.scanner` (primary tool), `properties.tools` (every tool), `properties.severity` (the Aegis severity, so `critical` and `high` stay distinct although both are SARIF `level: error`) and `properties["security-severity"]` (`9.5` critical, `8.0` high, `5.5` medium, `2.0` low, `0.0` info — the score GitHub code scanning shows as Critical / High / Medium / Low);
- `properties.context` and `properties.originalSeverity` for test / example paths;
- `properties.cwe`, `properties.owasp`, `properties.package`, `properties.packageName`, `properties.installedVersion` and `properties.fixedVersion` when set.

Each rule carries its CWE ids, then its OWASP labels, as `properties.tags`, and its `defaultConfiguration.level` and `properties["security-severity"]` follow the worst result of that rule.
