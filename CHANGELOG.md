# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.1.4](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.1.4) (2026-12-27)

### Added

- The npm package now names its GitHub repository, homepage and issue tracker, so the npm page can link to them.

### Changed

- `aegis tools install` removes older Trivy and TruffleHog copies that Aegis installed, once the new one is in place and works. A copy that is still running stays until the next install.
- A new version is released only if every CI job passed on that exact commit. Before, a release could go out while a check had failed, was cancelled or was still running.
- npm refuses to install Aegis on systems other than macOS and Linux, which it does not support.

### Fixed

- Without Bun, or with a Bun older than 1.4.5, `aegis` now says which version it needs and how to get it. Before, it stopped with only `bun: not found`, or started on an old Bun.
- Aegis now runs the Semgrep it installed when another one, such as Homebrew's, is on `PATH`. Before, the other version ran, and `aegis tools install` and `aegis tools status` showed its version. A Semgrep you installed yourself still runs when Aegis has not installed one.
- After an Aegis update, a scan now says which scanners are behind and gives one command to update them. Before, it called Trivy and TruffleHog not installed, or used another version from `PATH` without saying so.
- `aegis tools status` shows an older Trivy or TruffleHog that Aegis installed as `outdated`, not as `not_installed` or `system`.
- `AEGIS_TOOLS_AUTO_UPDATE=1` now also updates Trivy and TruffleHog when only an older copy is installed. Before, the scan skipped them.

## [1.1.3](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.1.3) (2026-12-24)

### Changed

- Scanner versions updated: Trivy 0.77.0 (was 0.70.0), TruffleHog 3.100.2 (was 3.95.2) and Semgrep 1.190.0 (was 1.158.0). The Trivy update fixes a high severity path traversal (GHSA-mcj4-mphf-j9ff). Run `aegis tools install` after updating: until then, scans skip Trivy and TruffleHog if Aegis installed them, and say so.

### Fixed

- Shield and `aegis scan` now find secrets they used to miss: values without quotes in `.env` and YAML files, a literal default after an environment lookup (`process.env.TOKEN || "…"`), and secrets on a line that ends with a comment such as `// example`. Placeholders and references to a variable or a secret store still pass. Shield is still experimental; see the [known limits](docs/CLI.md#known-limits).
- Shield no longer stops a commit only because one rule matched more than five times in a file at medium or low severity. It says how many matches it did not list. If a high or critical match is left out, the check still does not pass.
- `aegis tools install` now updates Semgrep and zizmor when they were installed with pipx. Before, it kept the old version and reported success.

## [1.1.2](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.1.2) (2026-12-23)

### Security

- A repository you scan can no longer run code through Bun or Git settings. Aegis starts Bun without the current directory's `bunfig.toml` and `.env`, overrides the `filter.*`, file system monitor and hook settings in the repository's `.git/config`, and does not let git fetch from a remote the repository names. Semgrep's own `git` calls and the Claude Code plugin's background scan are covered too.
- The cleanup of the old 0.x scanner cache no longer follows symlinks, so it cannot delete files outside the scanned directory.
- Files read from the scanned repository as configuration or manifests must be regular files inside it, up to 2 MB.
- Two built-in patterns that could take minutes on crafted input now run in linear time.
- For an untrusted target (`--ignore-target-config` or a git URL), `aegis:ignore` comments have no effect, and Semgrep, Trivy and Gitleaks no longer honour the target's own ignore files and comments where they have a switch for it. The [remaining gaps](docs/CLI.md#target-config-trust) are documented, and a `.gitleaksignore` in the target gives a warning.
- Control characters in file names and tool messages are replaced in terminal output and Markdown reports.

### Fixed

- A scanner that exits successfully but prints something other than its JSON report is now an `error`, not a clean run.
- The TruffleHog pre-commit example passed every commit. Add `--trust-local-git-config` to your copy.
- A malformed `%` escape in an MCP server URL no longer stops the whole scan.
- An `aegis-rules.json` that cannot be used, or that has unknown names, is reported instead of silently ignored.
- The Coverage section counts vendored directories and over-long lines the built-in rules did not examine.
- The cron wrapper creates `AEGIS_HOME` as private, so the first scheduled scan no longer refuses it.
- Hermes: `aegis_scan` returns the reason a tool failed or was skipped, and a timeout now stops the scanners too.
- Hermes: the plugin starts the CLI in an empty folder, not in the project. If you set `aegis_bin` to a relative path, make it absolute.
- Clones left in the temp directory by an interrupted scan are removed after a day.

### Changed

- Aegis Shield (`aegis check --staged` and `aegis hook`) is now marked experimental, and its known limits are documented.
- The npm package no longer ships type declarations, which nothing could import.
- **`AEGIS_*` variables are no longer read from a `.env` file in the current directory.** Export them in your shell instead.

## [1.1.1](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.1.1) (2026-12-20)

- Restrict what environment variables the Hermes plugin passes to the Aegis CLI, and document which local folders and report content the tools can access.

## [1.1.0](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.1.0) (2026-12-19)

- Add a ClawHub skill for reviewing saved reports. The Hermes integration remains report-only.

- Add Aegis Shield: `aegis check --staged` examines the Git index and blocks high or critical findings. Missing required coverage has a distinct exit status. Its optional pre-commit hook checks staged text, keeps existing hooks intact, and does not install scanners during a commit. Ordinary `aegis scan` stays report-only.
- Allow staged npm advisory checks through a dependency-free built-in matcher
  or explicitly selected, preinstalled Trivy. Both use prepared local data
  without downloading anything at check time; missing evidence cannot pass.
- Report incomplete staged npm coverage if either engine sees an unresolved
  required dependency or an orphaned nested lock entry.
- npm advisory checks remain opt-in. Use the built-in engine for `npm-shrinkwrap.json` with Trivy 0.70.0, which returned incomplete in the shrinkwrap verification. No scanner or database is downloaded during a staged check.

## [1.0.1](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.0.1) (2026-12-08)

Aegis 1.0.1 fixes the first-run problems found in a fresh-install QA pass of 1.0.0. It also adds saved-scan evidence commands and a Hermes Agent plugin. Aegis is still scan-and-report only: nothing in this release blocks, gates or approves anything, and `aegis scan` still exits `0` whenever the scan ran.

### Upgrade notes

- **`aegis --version` (also `-V` and `aegis version`) now prints the commit** in the form `<version> (<commit>)`, for example `1.0.1 (abc1234)`, or `<version> (commit unknown)` when no commit can be determined. Scripts or tools that parse the bare version from this output need to accept the suffix. (#33)
- **Scanner tools now live under `<AEGIS_HOME>/bin`** (default `~/.aegis/bin`; `AEGIS_TOOLS_DIR` still overrides the tool root). Semgrep and zizmor are installed with pipx or uv into `python/bin` under the tool root (by default `<AEGIS_HOME>/bin/python/bin`). As before, one of pipx or uv must be installed. Before, Trivy and TruffleHog went to `~/.aegis/bin` and Semgrep and zizmor to pipx's or uv's default location (usually `~/.local/bin`). A Semgrep or zizmor already on `PATH` at the pinned version is still used and is not moved; `aegis tools install` installs into the new tool root only when no copy at the pinned version is found. If you set `AEGIS_HOME` to something other than `~/.aegis`, Trivy and TruffleHog installed earlier under `~/.aegis/bin` are no longer found; run `aegis tools install` again or set `AEGIS_TOOLS_DIR=~/.aegis/bin`. `aegis tools install` now also requires `AEGIS_HOME` to be private when the tools go in the default `<AEGIS_HOME>/bin` (that is, when `AEGIS_TOOLS_DIR` is not set): it creates a missing one at `0700` and tightens an empty one (or one holding only `bin`, when neither is group- or other-writable); any other `AEGIS_HOME` that is not private, including a non-empty group- or other-writable one, is refused with an error that names the folder and what Aegis needs there (for a group- or other-accessible folder, its mode and `chmod 700 <dir>`). (#33)

### Added

- **Saved-scan evidence** (#31, with #30): private saved-scan history with SHA-256 verification before a saved report is compared or rendered (older reports without metadata render with an unverified warning); `aegis compare` checks root npm dependency fixes against a fresh Trivy result bound to the revision (missing evidence stays inconclusive, recurrences stay visible); and `aegis review provenance`, `triage` and `note` for recorded scanner evidence, actionable findings and a limited private Markdown draft.
- **Hermes Agent plugin** (`hermes-plugin/`, #27): two report-only tools, `aegis_scan` and `aegis_report`, and an `aegis` usage skill. It is installed from the repository (`hermes plugins install RohiRIK/aegis-security-agent/hermes-plugin`) and is not in the npm package. It scans local folders only, registers no hooks and runs nothing in the background.
- **Confidence and likely-false-positive hints** (#33): every finding gets a `confidence`, and findings that match a built-in hint (a SHA-1 inside a WebSocket handshake, a DER public-key prefix, a word-like storage-key prefix, an IP in a `placeholder=` attribute) are marked `likelyFalsePositive` with `low` confidence. They are marked, never dropped.

### Fixed

- **Catalog privacy error** (#33): it now names the folder, its current mode and the `chmod 700` fix. A missing `AEGIS_HOME` is created at `0700` and an empty one that you own is tightened; a non-empty, symlinked or foreign-owned folder is still refused (except one holding only `bin`; see Upgrade notes).
- **Optional scanners** (#33): Gitleaks and njsscan show up in `aegis tools install` and `aegis tools status` with install hints that fit the operating system (Homebrew only on macOS).
- **Triage and maintainer drafts** (#33): triage is ordered by severity, then confidence, and each entry carries the rule ID, tool, location, CWE and a specific reason. Maintainer drafts list the rule, severity, CWE, location, package, confidence and an evidence summary; scanner prose is reduced to plain words with links removed and token-like strings redacted.
- **Coverage and skip reasons** (#33): Trivy and zizmor report `nothing-to-scan` instead of `ok` when there is nothing for them to scan. Skip reasons name the switch that caused the skip, and the report records whether the target's `aegis-rules.json` was honoured or ignored, which scanners were selected and which tools had nothing to scan.
- **`aegis compare`** (#33): also counts unchanged findings (per tool) and says when a change comes from a different set of scanners or a changed target configuration.
- **Piped output and Semgrep** (#25): `aegis report` and `aegis scan --json` piped to another command are no longer cut off at 128 KB, and Semgrep's network version check is turned off.
- **Claude Code settings** (#25): a `settings.json` outside `.claude/` that holds Claude Code settings (for example a `~/.claude` copy) is scanned, together with the hook scripts it names.
- **Fewer false positives in built-in rules** (#25): `../../..` in a grep pattern or script-anchored path, IPs in comments, docs and private ranges, GCP service-account JSON with no real key, `curl -k` inside a grep pattern, `dangerouslySetInnerHTML` with a fixed string, and SHA-1 used for a certificate thumbprint.
- **Reports for external-only scans** (#30): built-in file coverage is shown as not applicable when no built-in rule family ran.
- **Project profile** (#25): reports gain a Project section that says what the project publishes (npm, container image, PyPI, crates, GitHub release), with the file and line.

### Maintenance

- The release workflow has a manual `publish-tag` fallback that publishes an already released tag to npm (#23, #24).
- The README is rebuilt around the Aegis Watchkeeper (#29), and unused runtime helpers are removed (#32).

## [1.0.0](https://github.com/RohiRIK/aegis-security-agent/releases/tag/aegis-security-agent-v1.0.0) (2026-12-04)

Aegis 1.0 is a scan-and-report tool. One command runs Semgrep, Trivy, TruffleHog and zizmor next to 129 built-in rules, and writes one de-duplicated `aegis/v2` report (JSON, HTML, Markdown, SARIF) with CWE and OWASP Top 10 labels. It never blocks, gates or approves anything: `aegis scan` exits `0` whenever the scan ran.

### Upgrading from 0.x

0.x was a security harness that installed hooks and plugins into your projects. 1.0 removes all of that; there is no data to migrate. Reports in `~/.aegis` stay readable and the scan cache refreshes itself.

- **Removed:** `aegis install`, `aegis verdict`, SAFE / RISKY / BLOCKED verdicts and their exit codes, the Claude Code and OpenCode hooks, the OpenCode plugin, the Docker sandbox, HITL, varlock and `aegis-policy.json`.
- **Clean up what 0.x left in a project:** remove the Aegis entry from `opencode.json` (OpenCode cannot load the removed plugin), and delete `.claude/hooks.json` if it only runs `dist/hooks/*.js`, and `aegis-policy.json`. `aegis scan` names these files when it finds them and never touches them. See "Upgrading from 0.x" in the README.
- **Replacements:** the Claude Code plugin (`/aegis:scan`, `/aegis:report`) instead of hooks, and your own CI step on `summary.json` or SARIF instead of verdict exit codes.

### Highlights

- **Orchestrator:** Semgrep, Trivy, TruffleHog and zizmor in parallel (Gitleaks and njsscan when on `PATH`), each under its own timeout; tools are pinned and checksum-verified by `aegis tools install`.
- **Built-in rules:** 129 rules in seven families, including `network-exposure` (servers on all interfaces, debug mode, credentialed wildcard CORS, cleartext HTTP, insecure cookies, SSRF) and `agent-config` (Claude Code settings, hooks, MCP servers, `SKILL.md` / `CLAUDE.md` / `AGENTS.md`).
- **Infrastructure:** Trivy IaC misconfiguration checks (Terraform, CloudFormation, Kubernetes, Helm, Dockerfile) and Semgrep packs picked by the languages and IaC in the target.
- **Labels:** CWE and OWASP Top 10:2021 on every built-in rule, and OWASP derived from the CWE for every external tool.
- **`aegis scan --diff[=<ref>]`** scans only changed files, and every report has a Coverage section (mode, revision, files scanned and excluded, tools run or skipped).
- **Claude Code plugin** (`aegis@aegis-security`): `/aegis:scan`, `/aegis:report`, the `aegis:guide` skill and an optional non-blocking background scan.
- **CLI:** `--summary` for agents and CI, `aegis report --min-severity / --limit`, `aegis --version`, `aegis help <command>`.

### All changes in this release

### ⚠ BREAKING
Aegis is now a scan-and-report tool. It reports findings and never blocks, gates or approves anything.

- **Verdicts and gating removed.** There is no SAFE / RISKY / BLOCKED verdict any more. `aegis scan` exits `0` whenever the scan ran, whatever it found, and `3` only when it could not run (bad target, clone failure, runtime error). The old exit codes `1` (RISKY) and `2` (BLOCKED) are gone, so CI jobs that gated on them must read `summary.json` or the SARIF instead. Reports show severity counts and the findings, with no verdict wording.
- **`aegis verdict` command and the verdict audit log removed** (`src/lib/verdict-log.ts`, `src/core/verdict.ts`).
- **Catalog layout changed.** Reports are written to `~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/` (UTC date and time; was `.../<verdict>/`), and `verdict.json` is now `summary.json` (no `verdict` field; `findings` still holds the severity counts).
- **`aegis install` and its flags removed** (`--opencode`, `--claude`, `--force`, `--skip-docker`), along with the `docker info` check.
- **OpenCode plugin removed**: `src/opencode/`, `opencode.json`, `.opencode/`, the `@opencode-ai/plugin` dependency, and the `main` / `exports` entries of `package.json` that only served it. The `aegis` bin is unchanged. The package no longer has runtime dependencies.
- **Claude Code hooks removed**: `src/hooks/`, `src/lib/hooks-template.ts` and the `dist/hooks` build step. The command router, the policy file (`aegis-policy.json`, `./policy-schema` export, `src/types/policy.ts`) and the command-gating helpers in `src/core/security.ts` (high-risk pattern matching, install-command parsing, sensitive-file and env stripping, single-package Trivy and Semgrep gates) are gone with them.
- **Docker sandbox, HITL / `approve_deploy`, varlock (`.env.schema`) and Graphify removed.** The TruffleHog pre-commit pin in `.pre-commit-config.yaml` is removed; an optional snippet with pin 3.95.2 and `--no-verification` is in `docs/examples/pre-commit-trufflehog.yaml`.
- Tool auto-update, previously read from `aegis-policy.json` (shipped as `false`), is now opt-in through `AEGIS_TOOLS_AUTO_UPDATE=1`.
- **TruffleHog runs with `--no-verification --no-update` by default.** Candidate secrets are no longer sent to their providers. `aegis scan --verify-secrets` is the only way to turn verification on. `--no-update` is always passed.
- **Homebrew is no longer used by `aegis tools install`.** Trivy and TruffleHog always come from the sha256-pinned archive (pins were previously skipped when brew was present); Semgrep and zizmor are installed at their pin with pipx, else `uv tool`. A failed download names the pin and mentions brew only as an unpinned manual alternative.
- **`aegis tools install` with no tool installs every tool** (Trivy, TruffleHog, Semgrep, zizmor); it used to print usage. `--all` is still accepted. A tool can be named positionally (`aegis tools install trivy`) or with `--tool`.
- **Usage errors exit `2`** (unknown command, flag, scanner or tool name, bad flag value), for `aegis`, `aegis scan`, `aegis tools` and `aegis report`. The top-level `aegis status` alias is removed; use `aegis tools status`.
- **`aegis scan --json` prints the `aegis/v2` report document** (see `docs/SCHEMA.md`) instead of the old summary-plus-findings object. `summary.json` gains `schema`, `total`, `rawFindingCount` and `skipped`.
- **`--scanners` and `aegis-rules.json` now apply to every tool**, not only the built-in families: `--scanners semgrep,trivy` runs just those two, and `"scanners": {"trivy": {"enabled": false}}` turns Trivy off.
- **`aegis report` now re-renders a catalogued scan** (`aegis report <run> [--format md|html|sarif|json]`). The old `.aegis/audit.jsonl` → SARIF conversion and its `--input` / `--output` flags are gone.
- SARIF result `fingerprints` are now keyed `aegis/v2` (they were `aegis/v1`), and results now also carry `partialFingerprints["aegis/v2"]`, which is what GitHub code scanning matches alerts on. The fingerprint values themselves change (repo-relative paths; see Fixed), so code-scanning tools treat existing alerts as new once.
- **`--timeout` is clamped to 24 h** (86400 s); larger values used to overflow the timer.
- `aegis scan --out` and `aegis report --output` write files with mode `0600`.
- **SARIF has one run per tool** (round 1, Argus). `runs[].tool.driver` is the tool that found the issue (`semgrep`, `trivy`, `trufflehog`, a built-in family, …) with that tool's version; it used to be a single `aegis-security-agent` run that credited every result to Aegis. Results carry `properties.scanner`, `properties.severity` (the Aegis severity, so critical and high stay distinct) and `properties["security-severity"]`; repo-relative URIs use `uriBaseId: "%SRCROOT%"`. Consumers that read `runs[0]` only must iterate `runs`. See `docs/SCHEMA.md#sarif`.
- **Findings on test, fixture, QA and example paths are kept, marked and capped at `low`** instead of being reported at full severity (secret rules) or silently dropped (rules that had a test-path exclude). They carry `context: "test" | "example"` and `originalSeverity`. The test-path pattern now also covers `test_*.py`, `scripts/qa/`, `__snapshots__/`, `test-data/`, `*.e2e.*`, `*_spec.rb` and `*.example` / `*.sample` files. See `docs/SCHEMA.md#path-context`.
- `.aegisignore` in the scan target is now only read for a trusted local target (never for a git-URL clone); see `--ignore-target-config` under Added.

### Added
- **zizmor runs in `aegis scan`** as the GitHub Actions scanner, next to Semgrep, Trivy and TruffleHog (`zizmor --format json-v1 --offline --no-exit-codes --min-severity low`, 60 s budget, selectable as `zizmor` in `--scanners` and `aegis-rules.json`). Findings are `zizmor/<audit>` at the audit's primary location, with zizmor's severity, its confidence in the message, a CWE id for six audits, and a fix that links the audit docs. A target whose config is not trusted (a git URL, or `--ignore-target-config`) also gets `--no-config --no-ignores --collect=all`, so the repo's `zizmor.yml`, ignore comments and `.gitignore` cannot hide findings. A repo with no workflows is a clean `ok` run (zizmor's exit 3 "no inputs collected"), and workflow files zizmor could not parse are counted in a warning. zizmor's output is never cached and the workflow text it quotes is never copied into a finding. `aegis scan --json`, `report.json`, `summary.json` and SARIF gain a `zizmor` tool entry; consumers that list tools by name should expect it.
- **Orchestrator core** (`src/core/orchestrator.ts`): Semgrep, Trivy, TruffleHog, Gitleaks and njsscan run in parallel next to the built-in families, each under its own timeout (Semgrep 120 s, Trivy 60 s, TruffleHog 90 s, Gitleaks 90 s, njsscan 120 s; `aegis scan --timeout <seconds>` overrides all of them). A tool that is not installed is reported as *skipped* with an install hint; one that times out or exits with an unexpected code is *degraded* with its error, and the other tools' findings are still reported. `--strict-tools` makes a degraded tool exit `3`.
- **`aegis/v2` schema and cross-tool de-duplication** (`docs/SCHEMA.md`). Findings carry `tools[]`, `cwe[]` and `owasp[]`. Findings from different tools on the same file within two lines are merged when they share a secret (compared by in-memory sha256, never written), a CWE id, or a rule id. Findings from one tool are never merged. Reports show the count before de-duplication.
- CWE ids from Semgrep metadata, Trivy `CweIDs` and njsscan; secret detectors (TruffleHog, Gitleaks, the built-in entropy scanner) are tagged CWE-798. Trivy findings now name the package, installed version and fixed version.
- **OWASP labels for every tool's findings** (`src/core/cwe-owasp.ts`). A finding with CWE ids but no OWASP label (Trivy, njsscan, zizmor) gets the OWASP Top 10:2021 categories of those CWEs, from the per-category CWE lists OWASP publishes. A Trivy dependency finding is labelled `A06:2021 - Vulnerable and Outdated Components` first, then its advisory's categories. Findings that already carry OWASP labels (Semgrep metadata, the built-in rule taxonomy) keep their own.
- **CWE / OWASP mapping for every built-in rule** (`src/core/rule-taxonomy.ts`). Every built-in regex rule maps to one or more CWE ids, and most to an OWASP Top 10:2021 category in Semgrep's own label format (`A03:2021 - Injection`). Built-in findings now carry `cwe[]` and `owasp[]` in `report.json`, SARIF and the HTML / Markdown reports. Because cross-tool de-duplication merges on a shared CWE, a built-in hit and a Semgrep hit on the same spot (for example MD5, CWE-327) now merge into one finding. CWE-798 stays reserved for the secret family, so path context treats the same findings as secrets as before. A test fails when a rule has no mapping or a mapping names a removed rule. SARIF rule `tags` now list OWASP labels after the CWE ids.
- `report.json` (the `aegis/v2` document) is written to every catalog run, and `aegis report` renders Markdown from it.
- **Apple-platform built-in rules** (`custom-patterns`): `macos-hardened-runtime-exception` (medium; `disable-library-validation`, `allow-unsigned-executable-memory`, `allow-dyld-environment-variables`, `disable-executable-page-protection` in an entitlements or plist file), `macos-sandbox-temporary-exception` (low) and `swift-keychain-accessible-always` (medium). The family now has 31 rules; the built-ins total 90.
- `aegis tools install zizmor` (pinned 1.33.1, via pipx or uv).
- Semgrep runs with `--metrics=off`.
- `aegis scan --ignore-target-config`: skip the target's own `aegis-rules.json` and `.aegisignore` (for a local checkout you don't trust). A clone from a git URL always ignores both. Documented in `docs/CLI.md`.
- A `WARNING: no external scanner ran` line on stderr when no external tool was installed or selected, since the result is then built-in pattern checks only.
- Built-in secret matches carry an in-memory sha256 of the matched value (never serialized), so two different credentials on nearby lines are no longer merged by the cross-tool de-duplication.
- `summary.json` gains `aegisVersion`, `startedAt`, `byTool` (per-tool severity counts, plus `reported` for findings merged under another tool), `tools` (each tool's version, status, error / warning / install hint / disabled reason), `disabled` and `warnings`. `report.json` gains `countsByTool`.
- Trivy findings carry `packageName`, `installedVersion` and `fixedVersion` as separate fields in `report.json` and SARIF, next to `package` (`name@version`) and the lockfile location.
- A tool that ran but reported its own problems gets a `warning` (kept `ok`): Semgrep's `errors[]` (for example files it could only partly parse) used to be discarded, so a clean Semgrep result could hide files it never analysed. Shown on stderr, in HTML / Markdown, in `summary.json` and as a SARIF `toolExecutionNotifications` entry.
- `aegis scan` handles SIGINT / SIGTERM: every running tracked process group is stopped (tools, `git clone`, `--version` probes; SIGTERM, SIGKILL after 2 s; a second signal kills at once), a temp clone is removed (cleanup is registered immediately after the directory is created, so a signal during the clone does not leave it behind), and the scan exits `130` / `143`. Before, tools in their own process group (Semgrep's semgrep-core / pysemgrep workers) kept running after Ctrl-C or a SIGTERM, and a signal during `git clone` left the clone directory and the git process behind.
- Tests: the orchestrator (timeouts, crashes, missing tools, selection), de-duplication, the report document round trip, and that auto-update stays off unless `AEGIS_TOOLS_AUTO_UPDATE=1`.
- **Claude Code plugin** (`plugin/`, listed in `.claude-plugin/marketplace.json` as `aegis@aegis-security`). Report-only: `/aegis:scan` runs a scan with `--summary` and summarizes the critical and high findings, `/aegis:report` summarizes a catalogued scan, and the `aegis:guide` skill teaches Claude how and when to use Aegis (flags, reading reports, triage, CI, safety rules). An optional background scan (an `async` `Stop` hook, off by default, `scan_on_stop` in `/config`) scans the project when it changed since the last scan and hands Claude the counts on its next turn; it always exits 0 and cannot block. The CLI is found through `plugin/scripts/aegis` (`$AEGIS_BIN`, `aegis` on `PATH`, `$AEGIS_SOURCE`, or the plugin's marketplace clone run with Bun).
- **`aegis --version`** (also `-V` and `aegis version`) prints the package version.
- **`aegis help <command>`** shows that command's help, the same as `aegis <command> --help`. `scan`, `report` and `tools` help now all print the banner first and exit 0.
- **`aegis scan --summary`** prints the `summary.json` content plus `catalogPath` (and `outPath` with `--out`, `notice` when no external scanner ran) as JSON on stdout: the compact result for agents, hooks and CI. It cannot be combined with `--json`.
- **`aegis report --min-severity <sev>` and `--limit <n>`** list only findings at that severity or worse, and at most `n` of them, worst first, in every format. The header counts still cover the whole scan, and the Markdown says how many findings were shown.
- Every value flag of `scan`, `report` and `tools` accepts `--flag=value` as well as `--flag value` (only `--format=` and `--tool=` did before).

### Changed
- CI and Release Please workflows pin every action to a commit SHA (with the version in a comment), check out with `persist-credentials: false`, and the publishing job runs `setup-bun` with `no-cache: true` so a poisoned dependency cache cannot reach the npm package. `aegis scan` (zizmor) now reports no findings on this repo's own workflows.
- **Path context has a third mark, `docs`.** A finding on a prose document (`*.md`, `*.mdx`, `*.markdown`, `*.rst`, `*.adoc`) is kept, marked `context: docs` and capped at `low`, with `originalSeverity`, like test and example paths. A secret finding (CWE-798, any tool) in a document is exempt: it keeps its severity and gets no mark. `bench/`, `benches/` and `benchmark(s)/` directories now count as `test`. `report.json` readers must accept `context: "docs"`.
- `docs/agents/aegis.md` and `docs/agents/AGENTS-security-section.md` rewritten as report-only; the AgentTrustBoundaries and SecretSafeHandling skills no longer hand off for verdicts.
- `CLAUDE.md` directives drop the varlock, PostToolUse-hook and Docker sandbox sections.
- The `command-path-safety` skill is no longer shipped as an active skill. Its content moved, unchanged apart from blocking and verdict language, to `skills/_advisory/command-path-safety/` (advisory reference) so the knowledge-skills slice can fold it into the CWE-78 / CWE-22 playbooks.
- Historical docs (architecture, SPEC, research, OpenCode port and similar) were rewritten or removed in this slice; see Docs below.
- CI now runs on pull requests to any base branch, so stacked PRs are checked.
- `src/smoke-test.ts` drops checks for the removed sandbox, router, pre-commit and `.env.schema` features.
- CI and the Release Please workflow pin Bun 1.4.5 instead of `latest`. `package.json` now declares `engines.bun` as `>=1.4.5`.
- `dist/` is no longer committed (it was already listed in `.gitignore`). CI runs `bun run build`, and `prepublishOnly` and `prepack` build before packing. The `aegis` bin and `package.json` `files` entry continue to point at `dist/` after that build, and `prepack` now builds it too, so `npm pack` and `npm publish` never ship a stale or empty `dist/`.
- npm publish lives only in `.github/workflows/release-please.yml`, and only when a GitHub release was actually created (`release_created == 'true'`). This fixes the Release Please check failure on main: the publish steps were guarded by a bare `if:` on the action output, and outputs are strings, so the string `"false"` is truthy. Ordinary pushes (including the MIT license merge) therefore attempted `npm publish` of 0.3.0 and failed with E404.
- Added `release-please-config.json` and `.release-please-manifest.json` with baseline `0.3.0`, so release-please will not reopen a 0.2.0 downgrade PR now that #3 is closed. A later 1.0.0 cut will use a `Release-As: 1.0.0` footer.
- No ANSI colour codes when stdout is not a terminal (pipes, CI logs, agents), or when `NO_COLOR` is set; `FORCE_COLOR` turns them back on.

### Removed
- `.github/workflows/release.yml`, the second npm publish path (tag push and `workflow_dispatch`).
- Committed scratch under `tasks/` (now gitignored).
- The unused `aegis/v1` event model (`src/events/`: `AegisEvent`, `createEvent`, `emitEvent`) and `eventsToSarif`. Nothing in the scan path emitted events.

### Fixed
- **Fingerprints no longer depend on the checkout path.** Semgrep, TruffleHog, Gitleaks and njsscan echo absolute paths, and their fingerprints were computed from them before the path was made repo-relative, so the same tree scanned from two directories (a CI workspace per run, say) produced different fingerprints. The parsers now hash the repo-relative path. TruffleHog's `verified` flag is also no longer part of its fingerprint, so `--verify-secrets` does not change a finding's identity.
- `parseReportDocument` (used by `aegis report`) did not validate what it read: a hand-edited `report.json` could put a string in `counts` or an arbitrary `severity` and have it printed into the HTML and Markdown output. Counts are now non-negative integers, severities must be one of the five levels (otherwise the report is rejected), and text and list fields are forced to strings. Markdown output also escapes `degraded`, `skipped` and `severity`, and `escapeMdCell` now escapes `[ ] ( ) !` so a value cannot become a link or an image.
- A timed-out tool left its child processes running (Semgrep's workers): tools now run in their own process group, which gets SIGTERM and then SIGKILL after 2 s. The timeout timer is cleared when the tool finishes.
- `aegis tools status` column padding: the State and Version columns were padded after colouring, so the escape codes were counted as width and the columns did not line up.
- Round 1 (Argus) rule noise in the built-in families:
  - `js-child-process-template-string` matched any `.exec(`…`)`, including SQLite / Drizzle `db.exec` and `RegExp#exec`. It now matches bare `exec` / `execSync` / `spawn` / `execFile` calls and calls on a `child_process` / `cp` handle only.
  - `shell-recursive-force-remove-root` matched `rm -f "$file"` (the `-r` was optional). It now needs both recursive and force (`-rf`, `-fr`, `-r -f`, `--recursive --force`).
  - `private-key-block` fired on a PEM header alone inside a string literal (a format check such as `toContain("-----BEGIN … KEY-----")`), which carries no key material.
  - `hardcoded-ipv4` fired on ASN.1 OIDs (`1.3.6.1.5.5.7.3.2`, `OID_… = "2.5.4.3"`), spec section numbers (`§3.1.3.7`) and SVG path / point data. Four-number windows inside a longer dotted run no longer match, and those lines are skipped.
  - `high-entropy-string-assignment` fired on kebab-case ids (`m365-groups-activity`), lower-case URL paths and character-set literals (`abcdef…`). A real random secret that merely contains a short run like `12345` or `ABCDE` still reports. Dashed hex / UUID-style values still report.
  - `weak-hash-sha1-broad` / `weak-hash-md5-broad` duplicated the language-specific rule on the same `createHash("sha1")` line; each construction is now one finding.
- Round 2 (litmus), found by scanning a command-classifier repo whose docs, tests and data quote dangerous commands:
  - `shell-*` rules (`rm -rf /`, `curl … | sh`, `chmod 777`, …) fired on comment-only lines (`// … rm -rf /`, ` * …`), on JSON prose fields (`"comment":`, `"description":`) and, as `high` / `critical`, on Markdown prose and benchmark data. Comment-only lines are now skipped outside prose documents; documents are marked `docs` and benchmark data `test` (see Changed), never dropped.
  - `weak-hash-md5-broad` / `weak-hash-sha1-broad` fired on a type declaration (`createHash(algorithm: "sha256" | "md5")` in a `.d.ts`), which constructs nothing. `.d.ts` files are excluded from those two broad rules.
  - `high-entropy-string-assignment` fired on model repo ids and file names (`unsloth/Qwen3.5-0.8B-GGUF`, `Llama-3.2-1B-Instruct-Q4_0.gguf`, `qwen2.5-3b-instruct-q4_k_m`). A value made of four or more short word / version / tag tokens joined by `- _ . /` is now an identifier; a base64 secret with slashes, or random pieces joined by dashes, still reports.
  - A password in a connection URL was two findings again after the per-value secret hash (built-in `basic-auth-in-url` hashes the password, TruffleHog's `URI` detector hashed the whole URL). TruffleHog's `URI` hit now hashes the password too, so the two merge into one finding.
  - The built-in 5-matches-per-rule-per-file cap was silent: a file with 40 matches looked like a file with 5. Matches past the cap are counted and the family's run gets a `warning` naming the rule, file and number left out (also shown in `summary.json`, HTML, Markdown and SARIF). The 2000-finding cap also sets a warning now.
  - A SIGINT / SIGTERM during `git clone` printed `git clone failed (exit 143)` next to the interrupt message. The interrupt is now the only message.
  - `toRelativePath` returned an absolute out-of-tree path un-normalised (`/repo/src/../../etc/passwd`); it is now `/etc/passwd`.
  - The interrupted state (`lastSignal`) was never reset, so a host that replaces `process.exit` saw every later scan as interrupted. `installScanSignalHandlers` now returns an uninstall function, and the state is cleared when the injected `exit` returns or on uninstall.
- Round 3 (SummonOS, a macOS / Swift repo), where the built-in families read **zero files**:
  - **An allowlist `.gitignore` hid the entire repository.** The walker read `.gitignore` as exclusion patterns, dropped `!` lines, and treated `/*` as "anything at any depth", so SummonOS's `/*` then `!/docs/` … left `filesScanned: 0` and every built-in family silently clean (only Semgrep reported). Ignore files now honour `!` negation (last matching rule wins, per source) and a leading `/` anchors to the root. A file git tracks (`git ls-files`, run only for a trusted local target) is never hidden by `.gitignore`, as in git, so tracked-but-not-allowlisted trees (`incubator/`, `macctl/`) are scanned. `exclude_paths` and `.aegisignore` still hide what they name.
  - **A target's `.gitignore` was honoured even for a git-URL clone or `--ignore-target-config`**, so a repository could hide tracked files from the built-in scan with its own ignore file. It is now treated like `.aegisignore`: only for a trusted local target.
  - **A built-in walk that reads no file now says so.** Every built-in family carries a `warning` ("no files were scanned: N path(s) were hidden by exclude_paths, .aegisignore or .gitignore …"), so an empty result is not mistaken for a clean one.
  - `disabled-security-control` matched `nosec` inside `nanoseconds` (`uptimeNanoseconds`, `Task.sleep(nanoseconds:)`), 8 medium findings on SummonOS. `nosec` and `nosemgrep` now need word boundaries; `# nosec`, `#nosec B602` and `// nosec G104` still match.
  - `shell-recursive-force-remove-root` fired on every `rm -rf "$VAR"`, although its title and fix text describe unquoted or root-reaching targets. A bare quoted variable is one empty argument when unset (`rm` removes nothing), and `"$VAR/sub"` reaches `/sub`, not the root. It now flags a literal `/…`, an unquoted `$VAR`, and a quoted variable with a root-reaching tail (`"$VAR/"`, `"$VAR"/*`, `"$VAR/*"`), which is ShellCheck SC2115's definition. 25 of SummonOS's 30 high findings were quoted `rm -rf "$APP"` / `trap '/bin/rm -rf "$WORK"'` lines.
  - `high-entropy-string-assignment` fired on filesystem paths (`/Library/Developer/CommandLineTools/…/libTestingMacros.dylib`, `Config/Widget-Info.plist`, `plugins/…/MacNetworkUI/`, `@executable_path/../Frameworks`) and on camel-case API and key names (`NSAutomaticSpellingCorrectionEnabled`, `Xcode.DebuggerFoundation.Launcher.LLDB`). Both are now identifiers, but only when no path segment is secret-like: a 16+ character run that is not made of words, or a hex or UUID segment, is still reported (round 4 replaced the first draft's 4.5 bits/char whole-segment gate; see below), so a random key with a `/Users/` prefix, a `.ext` tail or a `..` (`<random32>/a.sh`) is not hidden. `isDelimitedName` also no longer accepts a run of three or more `Word1-Word2-Word3` tokens (a generated key).
  - `literal-traversal-path` fired on dyld rpaths in Xcode projects (`"@executable_path/../../../../Frameworks"`). Lines with `@executable_path/`, `@loader_path/` or `@rpath/` are excluded.
  - A prose-looking JSON key under a `package.json` `"scripts"` object (`"description": "rm -rf …"`) was skipped as prose although every `scripts` value is a command. It is now scanned; the same key outside `scripts` is still skipped.
  - `isSecretFinding` now treats every built-in secret-family hit (including `private-key-block`, which has no secret hash) as a secret, and the built-in scan tags those findings `CWE-798` itself, so path context can never cap it.
  - The 2000-finding cap warning was attached to every built-in family; it now goes only to the families whose findings fill the capped result.
- Round 3 review:
  - `git ls-files` (and every other git invocation in `src`) ran the scanned repo's `core.fsmonitor` helper from `.git/config`. Invocations now pass `-c core.fsmonitor=false -c core.hooksPath=/dev/null -c protocol.file.allow=never --no-optional-locks`, set `GIT_CONFIG_NOSYSTEM=1` and `GIT_TERMINAL_PROMPT=0`, and clear inherited `GIT_DIR`, `GIT_WORK_TREE` and `GIT_CONFIG`.
  - `--ignore-target-config` help (and the Target config trust table) now names `.gitignore` alongside `aegis-rules.json` and `.aegisignore`.
  - `shell-recursive-force-remove-root` treats two variables joined by a slash (`"$A/$B"`, `"${A}/${B}"`) as a root-reaching tail.
- Round 4 (a Node/TypeScript job-search repo with Markdown, Typst and PDF output paths):
  - `high-entropy-string-assignment` no longer reports a long file name. Round 3's whole-segment 4.5 bits/char gate fired on any path segment of about 60 characters or more, because entropy grows with length (a `…-Compiled-Final-Version.pdf` name scored 4.6). A path segment is now secret-like when it is a hex or UUID value of 16+ digits (a hex string tops out at 4 bits/char, so it could never reach an entropy gate) or contains a 16+ character alphanumeric run in which fewer than 70% of the letters sit inside words. `<hex32>/a.sh`, `/Users/<hex32>` and `<hex32>/../x` (and the same with a UUID) are tested as secret-like. A random run of lower-case letters only is a known miss.
  - `hardcoded-ipv4` no longer reads a browser User-Agent version (`Chrome/120.0.0.0`, `Edg/120.0.0.0`) as an address; `http://8.8.8.8` still reports.
  - `weak-cipher-des` no longer matches a bare quoted `"des"` (a French stop word in a language-detection list) unless the line mentions a cipher, crypto, algorithm, encrypt, decrypt, key or mode. `des3`, `des-*`, `DES.new(` and `triple DES` are unchanged.
  - The `ScanDirectoryOptions.trustTargetConfig` JSDoc said `.gitignore` is always read; it is read only when the option is true.
  - `isGitUrl` rejects `file://` and local paths on purpose (the clone runs with `protocol.file.allow=never`); commented in `src/cli/scan.ts` and `src/lib/git.ts` and covered by a test.
- Round 4 review:
  - The User-Agent IPv4 skip is limited to the product tokens `Chrome`, `Chromium`, `Edg`, `Edge`, `Firefox`, `Safari`, `Version`, `OPR`, `AppleWebKit`, `Gecko`, `Mozilla` and `CriOS`. A generic letter-slash lookbehind had hidden real addresses (`host=foo/8.8.8.8`, `proxy: http/1.2.3.4`, `https://cdn.example.com/8.8.4.4/health`, `gateway/10.0.0.1`).
  - The 16+ mixed-case-and-digit path-segment arm is restored (`/Users/x9TokenSecretValue1ab/id` reports). `wordShare` stays only as the replacement for the 4.5 whole-segment gate.
  - A bare quoted `"des"` now looks for a context token anywhere on the line, including `encrypt`, `decrypt`, `getInstance`, `SecretKeyFactory` and `SecretKeySpec` (`SecretKeyFactory.getInstance("DES")`, `new SecretKeySpec(raw, "DES")`, `const x = "des"; // cipher`).
  - A path-shaped value with a hex or UUID segment skips the `high-entropy-string-assignment` 4.0 entropy gate, so `<hex32>/a.sh` and `<uuid>/a.sh` report end to end. Bare hex assignments still use the gate. No path-shaped hex/UUID assignments were found in the jobsearch, SummonOS or litmus targets; a full git SHA used as a path segment in an assignment would report.
- Round 5 (OWASP Juice Shop, an intentionally vulnerable TypeScript / Angular app, scored against its documented vulnerabilities):
  - Semgrep also runs the `p/javascript` registry pack. `p/security-audit` and `p/secrets` have no ERROR-severity rule for Express / Sequelize, so `sequelize.query` with an interpolated template string (SQL injection) was never reported.
  - New built-in rules: `nosql-where-injection` (MongoDB `$where` built by concatenation or interpolation, high), `angular-bypass-security-trust` (`bypassSecurityTrust*` on a non-constant value, medium), `xml-external-entities-enabled` (`XML_PARSE_NOENT` / `XML_PARSE_DTDLOAD`, `noent: true`, `LIBXML_NOENT`, lxml `resolve_entities=True`, Java `setExpandEntityReferences(true)`, high), `express-serve-index` (directory listing, low) and `hardcoded-hmac-key` (`createHmac(alg, "<key>")`, Python `hmac.new(b"<key>")`, high, CWE-798). `archive-entry-path-join` also reports an archive entry name copied into a variable (`zipEntry.path`, `entry.fileName`; not bare `entry.path`). New `hardcoded-hex-private-key` (`privateKey` / `private_key` assignment of 64 hex digits, optionally `0x`-prefixed, high). The built-ins now total 96.
  - `weak-cipher-des` reports `createCipheriv("des", …)`, `createDecipheriv`, `createCipher` and `createDecipher` with no other context word, Java `"DES/CBC/PKCS5Padding"` and `"DESede"`, Go `des.NewCipher` / `des.NewTripleDESCipher` / `"crypto/des"`, and Python `DES3.new` / `from Crypto.Cipher import DES`.
  - `looksLikeIdentifier` runs the secret-like path-segment check before the lower-case absolute-path shortcut, so `/tmp/<hex32>`, `/var/cache/<hex32>` and `/nix/store/<hex32>` are no longer hidden. No prior target had such a value.
  - False positives removed: `literal-traversal-path` on Sass `@use '../../..'` and dynamic `import('../../..')` (16); `weak-hash-md5-broad` on Terraform `filemd5()` (4); `weak-hash-sha1-broad` on `createHmac('sha1', …)`; `js-eval-on-runtime-value` on `new Function('a', 'return import(a)')` (all string literals); `shell-recursive-force-remove-root` on `rm -rf /var/lib/apt/lists/*`; `high-entropy-string-assignment` on Ethereum addresses, IPFS CIDv0 hashes, Google OAuth client ids, `--max_old_space_size=4096`, `ELBSecurityPolicy-TLS13-1-2-2021-06` and a word-and-timestamp image file name (22).
  - The round-4 long-filename test now uses a value with a 16+ character word run (`…-CommandLineTools-…`), so it exercises `wordShare`.
- Round 5 review:
  - `literal-traversal-path` no longer drops a whole line that mentions `import(` or `require(`. The skip is a lookbehind on the opening quote, so `import('../../../x')` is still excluded and `require("fs").readFileSync("../../../../etc/passwd")` reports.
  - `js-eval-on-runtime-value` treats only a plain string or a backtick literal with no `$` as constant, so `new Function(\`return \${userInput}\`)` and `eval(\`\${x}\`)` report.
  - The Semgrep cache key is derived from `SEMGREP_CONFIGS` (`SEMGREP_SCAN_FLAGS`) and includes `p/javascript`.
  - `nosql-where-injection` matches a mixed-quote concatenation (`$where: "this.name == '" + name`).
  - The apt/apk `rm -rf` skip requires the prefix to end at `*` or the end of the argument, so `rm -rf /var/lib/apt/lists/../../..` still reports.
  - `express-serve-index` ignores a `function serveIndex(` definition.
  - `archive-entry-path-join` no longer treats `const x = entry.path` as zip-slip (`entry.path` is also a fast-glob / readdirp / klaw field). `entry.fileName`, `entry.entryName` and `zipEntry.path` stay. There is no file-level content filter, so Juice Shop's `const fileName = entry.path` is a documented miss.
  - `weak-cipher-des` accepts Java `"DES/…"` only as `DES/(ecb|cbc|cfb|ofb|ctr|gcm|pcbc)/…`, so `"des/utils/index"` does not match.
  - New `hardcoded-hex-private-key`: a `privateKey` / `private_key` assignment of 64 hex digits, optionally `0x`-prefixed (high). A 40-hex Ethereum address does not match.
- Round 5 re-review:
  - `js-eval-on-runtime-value`: the `new Function` constant-argument skip is now `\s*(?:LIT\s*,\s*)*LIT\s*,?`, which does not backtrack exponentially on space-separated literals (`new Function('a'  'a' … x)` reports in well under 100 ms). A guard test runs every built-in regex against 2000-character pathological lines and requires each to finish in under 200 ms.
  - The apt/apk `rm -rf` skip requires `*` to end the argument (`\*(?=[\s;&|)"']|$)`), and an exempt first argument does not skip the line when a later argument is absolute or contains `..`.
  - `hardcoded-hex-private-key` is case-insensitive, accepts a `\w*` prefix (`myPrivateKey`, `PRIVATE_KEY`) and an optional quote before the separator (JSON `{"privateKey": "…"}`), and rejects `==`, `privateKeyHash`, `publicKey` and 40-hex values.
  - `weak-hash-md5-broad` / `weak-hash-sha1-broad` use `(?<![A-Za-z0-9])` so `hash_md5(`, `_md5(` and `getMd5(` report, while `filemd5(` does not. The HMAC-SHA1 skip is a lookbehind on the quoted `"sha1"`, so a separate `sha1(pw)` on the same line still reports.
- Round 5 third review:
  - `weak-hash-md5-broad` / `weak-hash-sha1-broad` now use `(?<!file)md5(` and `(?<!file)sha-?1(` (still case-insensitive), so `computeMd5(`, `myMD5(`, `hashSha1(` and `hashSHA1(` still report as they did on main, along with `hash_md5(` and `_md5(`. Terraform `filemd5(` / `filesha1(` stay skipped.
  - The apt/apk `rm -rf` skip is cancelled by any further argument after the exempt path (`\s+(?!\d*[<>])[^\s;&|)#]`), except a following command (`&&`), a redirect (`2>/dev/null`), or the end of the statement. `rm -rf /var/lib/apt/lists/* $HOME` (and `~`, `"$DIR/"`, `"$d"/`, `--no-preserve-root /`, `foo /`) report; `lists/*` alone, `lists/* && apt-get clean` and `lists/* 2>/dev/null` do not. `rm -rf /` and `rm -rf --no-preserve-root /` still report as on main.
  - `isPublicValue` only treats a `--flag=` value as public when it is a number with an optional unit (`4096`, `512m`) or `true`/`false`. A 12-character random value (`--password=Zq8vT2mKwRnL`) reports.
  - The ReDoS guard also runs every rule's `lineExcludes` and `pathExcludes`, plus `looksLikeIdentifier` and `isPublicValue`, against the same 2000-character pathological lines (each under 200 ms).
  - Documented (CHANGELOG / ARCHITECTURE): a path value with a UUID or hash segment assigned to a key-like name reports. That is a known false-positive tradeoff.
- Paths in every output are repo-relative and normalised (`./` and `a/../` segments removed), including when a tool reports the scan root's realpath (macOS `/private/tmp` for `/tmp`). The scan root itself is `.`. A path outside the root is left absolute (intentionally), so it is never mistaken for a repo file — a relative path that would normalise to `../…` is rewritten as an absolute path. A `..hidden` directory name is not treated as an escape.
- `aegis-rules.json` `custom_scanners` was never read (the parser only knew `scanners`). Both keys are now accepted; `scanners` wins per scanner. This repo's own config is renamed to `scanners`, so its `hardcoded-ip: false` now takes effect.
- `aegis scan --help` now lists `--scanners` (and every other accepted flag).
- `aegis tools install --ci` was ignored; it now fails unless the tool ends up installed at its pin.
- The precedence comment in `src/core/rules-config.ts` and `docs/CLI.md` now reads disable > `--scanners` > enable-all > config > default.
- `scripts/check-docs-sync.sh` quotes its `printf` format; `scripts/check-md-links.ts` checks the repo root with a trailing `/` so a sibling directory with the same prefix is not treated as inside it.
- CI `pull_request` also triggers on `labeled` / `unlabeled`, so adding or removing `docs-skip` re-runs docs-sync.

### Docs
- Rewrote README, `docs/README.md`, `docs/ARCHITECTURE.md` and `docs/CRON.md` for the scan-and-report orchestrator vision. Current behaviour is described as it is; 1.0 work (merged schema, de-duplication, OWASP / CWE mapping, zizmor, plugin) is marked planned and not claimed to work.
- Added `docs/CLI.md` (matches `aegis --help` today, including flags that work but are missing from help), `docs/TOOLS.md` (licences, network use, install, TruffleHog verification; Python tools are pinned by version only, with no archive hash), and an optional pre-commit snippet at `docs/examples/pre-commit-trufflehog.yaml` (TruffleHog 3.95.2, `--no-verification --no-update`).
- `docs/SIEM.md` now describes shipping `report.json`, SARIF and `summary.json`; the `aegis/v1` audit-log section and its shipper configs are removed.
- Added `docs/SCHEMA.md` (the `aegis/v2` report, finding fields, de-duplication rules). README, `docs/CLI.md` (regenerated from `--help`), `docs/TOOLS.md`, `docs/ARCHITECTURE.md`, `docs/CRON.md`, `docs/SECURITY-HARDENING.md` and `docs/agents/aegis.md` updated for the orchestrator core.
- `docs/CRON.md` and `deploy/cron/targets.conf.sample` use real scanner names, state the real default (every installed tool and enabled built-in family), and the notify contract no longer claims a wrapper exit `2` reaches the notify command.
- `docs/SECURITY-HARDENING.md`: "An allowed clone" wording fix.
- `docs/SECURITY-HARDENING.md` rewritten around the current scan path (no verdict / hook language).
- Documented that catalog `<YYYY-MM-DD>/<HHMMSS>` directories are UTC, and that the cron wrapper runs `scan --target` (it writes the catalog; it does not pass `--no-catalog --json`).
- Removed stale docs (retained in git history): `docs/research/`, `docs/source-research/`, `docs/design/`, `docs/PLAN.md`, `docs/SPEC.md`, `docs/MEGA-EXPANSION.md`, `docs/FINAL-VERIFICATION.md`, `docs/AUDIT-claude-opus.md`, `docs/qa-report.md`, `docs/RECON-dual-purpose.md`, `docs/summary-letter.md`, `docs/ADR-opencode-port.md`, `docs/OPENCODE-PORT.md`, `docs/arch-review.md`, `docs/AEGIS.md`.
- CONTRIBUTING now states the docs-in-sync rule. CI job `docs-sync` fails when `src/cli/**` changes without a `README.md`, `docs/`, or `CHANGELOG.md` change, unless the PR has the `docs-skip` label.
- `.trufflehogignore` header no longer says the file was generated by `aegis install` (that command is gone).

## [0.3.0] - 2026-07-26

Multi-language built-in scanner engine + dual-purpose pivot. Aegis now carries its own
detection engine: five in-process scanners match Python, PowerShell, Shell, JS/TS and
language-agnostic sinks with no external binary on the box, so a scan degrades gracefully
instead of going quiet when Semgrep or Trivy is missing. Scanner selection, severity and
entropy gates move into a checked-in `aegis-rules.json`, letting a repo tune its own signal
without forking rules. The HTML report gains a severity heatmap, per-scanner detail cards, a
fix-guide column and dark mode. Suite is 676 tests, 0 fail, across 35 files.

### Added
- **5 built-in in-process scanners** — `custom-patterns`, `gitleaks-replacement`, `path-traversal`, `hardcoded-ip`, `weak-crypto` — run regex-based matching directly with no external binary required, configurable per-scanner via `aegis-rules.json` or CLI flags
- **87 polyglot detection rules** (84 pattern rules + 3 path rules, 96 regexes) split across the five families — `gitleaks-replacement` (28), `custom-patterns` (28), `weak-crypto` (15), `path-traversal` (11), `hardcoded-ip` (2). Language-tagged for Python (eval, pickle, os.system, verify=False, f-string SQLi), PowerShell (IEX, SkipCertificateCheck, Assembly::Load), Shell/Bash (pipe-to-shell, curl-pipe-sh, rm -rf /, chmod 777) and JS/TS (child_process.exec, eval, crypto.createCipher weak algos, jwt.verify no-algo); the remaining 62 rules are language-agnostic and reach Go/Ruby/Java/PHP/Rust/C# sinks plus AWS/GitHub/OpenAI/SSH key shapes, JWT, base64 blobs and entropy-gated generic secrets
- **Rules configuration** (`aegis-rules.json`) — per-scanner `enabled`, `severity`, `entropy_threshold`, plus global `exclude_paths`; CLI overrides `--scanner-disable X,Y` / `--scanners X,Y` / `--scanner-enable-all`
- **Enhanced HTML report** (`src/report/html.ts`) — severity heatmap bar (CSS proportional segments), scanner detail cards (name, version, status, duration, finding count), fix guidance column (from `src/report/fix-guide.ts`), dark mode (`@media prefers-color-scheme: dark`)
- **Headless `aegis scan` subcommand** — runs Semgrep + Trivy + TruffleHog against a target directory or git URL, returns unified SAFE | RISKY | BLOCKED verdict with exit codes 0/1/2/3
- **Catalog writer** (`src/report/catalog.ts`) — writes `report.html`, `report.sarif`, and `verdict.json` under `~/.aegis/<Repo>/<YYYY-MM-DD>/<verdict>/`; `AEGIS_HOME` env override
- **TruffleHog normalizer** (`trufflehogToNormalized` in `src/core/security.ts`) — secrets findings now reach SARIF/catalog alongside SAST and CVE results
- **Verdict computation** (`src/core/verdict.ts`) — `computeVerdict()`, `tallySeverities()`, exit-code mapping
- **SARIF builder extraction** (`findingsToSarif` in `src/sarif/builder.ts`) — `eventsToSarif` now delegates to it (behavior-preserving)
- **Git URL scanning** with safety gates — shallow clone (`--depth 1`) into 0700 temp dir, `--allow-untrusted` required, `--branch`/`--subpath`/`--max-repo-size-mb` (default 2048 MB), `finally` cleanup + >24h orphan cleanup
- **Cron automation scripts** (`deploy/cron/aegis-scan.sh`, `crontab.sample`, `targets.conf.sample`) — OS cron wrapper with POSIX `flock` overlap protection, repeatable `--target` or `--config` file, logs to `~/.aegis/cron.log`
- **Cron setup guide** (`docs/CRON.md`) — installation, configuration, notification hooks, log rotation, troubleshooting
- **`getScannerVersionSafe`** in scanner.ts — safe version lookup for report metadata
- **Hardened `runScannerWithTimeout`** — catches `Bun.spawn` failures on missing binaries → degraded (never SAFE-by-omission)
- **676 tests, 0 fail** across 35 files (1556 `expect()` calls, 15 snapshots), TypeScript 7 strict-mode clean (`tsc --noEmit` passes)

### Changed
- `aegis-policy.json` — relaxed to permissive-by-default: `run_shell.default` → `"host"`, `edit_file.default` → `"allow"`, `host_passthrough` → `".*"`, trimmed `high_risk_patterns` to truly destructive commands only, disabled scanners
- `.gitignore` — added `graphify-out/` (Graphify knowledge graph output) and Python artifact patterns
- `ensureLatest` test now hermetic (`_readAutoUpdatePolicy`/`_setAutoUpdateOverride` in manager.ts) — full suite 0 fail
- Policy is permissive-by-default since commit 6f26a17 — `routing.sandbox_required` and `degraded_mode` are legacy/inert
- Plugin/hooks mode descoped — primary mode is headless scanner + cron
- README restructured around two modes (AI-integrated scan + standalone cron) with tested quick-starts

## [0.2.2] - 2026-05-09

> Renumbered from `0.3.0`: this entry was never tagged or published (npm stops at `0.2.1`),
> and `0.3.0` is now the 2026-07-26 scanner release above.

### Added
- `NormalizedFinding` type for per-finding data in scanner events
- `semgrepToNormalized()` and `trivyToNormalized()` converter functions
- SARIF 2.1.0 types and `eventsToSarif()` builder (zero external dependencies)
- `aegis report --format sarif` CLI subcommand (stdout by default, `--output` for file)
- `correlation` field populated on all emitted events (sessionId, toolCall)
- SIEM integration guide (`docs/SIEM.md`) with Vector, Fluent Bit, Splunk, Datadog shipper configs
- Golden snapshot tests for mixed Semgrep/Trivy SARIF output
- `endLine` field on `SemgrepFinding` type (optional, backward-compatible)

### Changed
- `scanner.finding` event evidence enriched with `findings: NormalizedFinding[]`, `detailPath`, `fingerprint`
- `detailPath` from `proxyResult()` now propagated to event evidence in all handlers
- `SemgrepResult` raw type widened with `path` and `end.line` fields

## [0.2.1] - 2026-05-09

### Changed
- `RouteDecision` type simplified from `"host" | "sandbox" | "hitl"` to `"host" | "sandbox"` — high-risk commands now route to sandbox with advisory warning
- Audit log renamed from `.aegis/audit.log` to `.aegis/audit.jsonl` to reflect NDJSON format

### Removed
- `"hitl"` variant from `RouteDecision` — HITL routing fully removed from router
- `approve_deploy` action and `hitl_timeout_seconds` field from `AegisPolicy` type
- `hitl_timeout_seconds` from known/deprecated policy keys — now treated as unknown key

## [0.2.0] - 2026-05-08

### Added
- Unified `AegisEvent` envelope type (`src/events/types.ts`) with `schema: "aegis/v1"`, typed `AegisEventKind` (8 kinds), and `AegisEventSeverity`
- `createEvent()` helper for constructing typed events
- `emitEvent()` for writing NDJSON to `.aegis/audit.log`
- Typed event emission in all OpenCode handlers (before, after, env, permission, session)
- Typed event emission in Claude Code `pre-tool-use` hook
- `validatePolicy()` runtime validation with deprecation warnings and regex syntax checking
- Golden output snapshot tests for all event kinds (`src/events/snapshot.test.ts`)
- Backward-compatible audit log reader: parses both legacy `type: "aegis_verdict"` and new `schema: "aegis/v1"` records

### Changed
- `AegisPolicy` type unified into `src/types/policy.ts` — 3 duplicate definitions eliminated
- `VerdictEvent` now written in `AegisEvent` format (`kind: "scanner.summary"`) with evidence payload
- `appendVerdictEvent` and `readRecentVerdicts` use the new format while reading both old and new
- Claude hooks are now fully audit-only (never block, always exit 0)
- `safeClaude()` error boundary guarantees JSON output even on parse failures

### Removed
- HITL gateway (`src/hitl-gateway.ts`) — deleted entirely
- Sandbox command rewriting — deferred indefinitely, commands pass through unchanged
- `RoutingPolicy` duplicate type — replaced by `Pick<AegisPolicy, ...>`

### Deprecated
- `hitl_timeout_seconds` policy field — ignored with deprecation warning via `validatePolicy()`

## [0.1.18](https://github.com/RohiRIK/aegis-security-agent/compare/v0.1.17...v0.1.18) (2026-05-08)


### Bug Fixes

* release workflow — publish inline on release-please, add manual dispatch fallback ([6d127d3](https://github.com/RohiRIK/aegis-security-agent/commit/6d127d312e9c04fd386c1a50877013029b3d20a1))
* remove all preflight dead code, bump v0.1.18 ([72214d6](https://github.com/RohiRIK/aegis-security-agent/commit/72214d685a6a19255054afee962fe6de3eca1a30))
* skip npm publish when version already exists — prevents false CI failures ([24f52f2](https://github.com/RohiRIK/aegis-security-agent/commit/24f52f2eab9e79603b3ce3aec1a97eccbb0c3051))

## [0.1.17](https://github.com/RohiRIK/aegis-security-agent/compare/v0.1.16...v0.1.17) (2026-05-07)


### Bug Fixes

* strip preflight system — plugin loads instantly, never blocks tool calls ([0c3dc54](https://github.com/RohiRIK/aegis-security-agent/commit/0c3dc5488671458c2199e9d226bde5f5814fa1f1))

## [0.1.18] - 2026-05-08

### Added
- Project logo (`assets/logo.svg`) and wired to README header
- `timeout 300` wrappers on all 6 scanner commands in `docs/agents/aegis.md` with exit-code 124 handling

### Changed
- Rewrote `docs/AEGIS.md` — fixed 7 factual errors, documented timeout/caching/verdict-history/provisioner-CLI/runtime-dirs
- Bumped @aegis agent prompt from "Aegis v1" to "Aegis v2"

### Removed
- All remaining preflight dead code from source: `printPreflightSummary` (ui.ts), T-001/T-002 smoke tests, `preflight` npm script, stale comments and test names referencing preflight
- `src/preflight.ts` deleted entirely

## [0.1.17] - 2026-05-07

### Removed
- Entire preflight system — no more `session.created` event handler, no Docker detection, no varlock checks, no subprocess calls at plugin startup
- Shared mutable state (`preflightPassed`, `preflightRan`, `preflightPromise`, `degraded`) from plugin factory
- Preflight gate (polling loop + timeout race) from `tool.execute.before` handler
- `createSessionHandler` and `runDefaultPreflight` from session handler module

### Fixed
- **"Preflight not initialized — tool calls blocked"** can no longer occur — the plugin loads instantly with zero async I/O beyond policy file read
- Plugin factory returns 5 hooks (was 6) — no `"event"` hook registered

### Changed
- `createBeforeHandler` signature simplified: `(policy, client?)` instead of `(policy, getPreflightPromise, preflightPassed, client?)`
- `createCompactionHandler` signature simplified: `(policy)` instead of `(getPreflightStatus, getDegraded, policy)`
- `bootstrapAegisDir` kept as standalone export for `@aegis` agent use

## [0.1.16] - 2026-05-06

### Fixed
- Plugin no longer blocks tool calls when preflight hangs — `safe()` wrapper now always swallows errors (advisory-only mode)
- `tool.execute.before` handler races preflight against a 5-second timeout instead of awaiting indefinitely
- Plugin init survives missing or corrupt `aegis-policy.json` — falls back to empty policy instead of crashing

## [0.1.15] - 2026-05-06

### Added
- 3 enriched security skills with full directory structure (SKILL.md + reference docs + workflows):
  - **AgentTrustBoundaries** — TrustBoundaryPatterns.md, ContextCrushDefense.md, 2 workflows
  - **SecretSafeHandling** — CloudCredentialPatterns.md (AWS/GCP/Azure), SecretHandlingPlaybook.md, 2 workflows
  - **CommandPathSafety** — CommandInjectionPatterns.md (OWASP vectors), PathTraversalAndInstallerSafety.md, 2 workflows
- Installer recursively copies full skill directories (not just SKILL.md)
- `scripts/verify-version-sync.ts` — pre-publish check that all version references match `package.json`
- Version sync step added to CI and release workflows

### Changed
- `package.json` files field: `docs/skills/*/SKILL.md` → `docs/skills` (publishes full skill directories)
- Integration tests verify all 15 skill files install correctly
- ARCHITECTURE.md updated with current deployment map, binary path structure, and version history

## [0.1.14] - 2026-05-04

### Changed
- Agent definition (`agents/aegis.md`) now **always overwrites** on install — must stay in sync with package version.
- Agent permissions switched from restrictive allowlist (`"*": deny`) to permissive denylist (`"*": allow` + block only destructive commands).
- `webfetch` permission changed from `deny` to `allow`.
- Plugin shim changed to **no-op** (observation-only mode: registers no hooks, blocks nothing).
- Advisory-only mode — all enforcement warns instead of blocking.
- ARCHITECTURE.md added with full system documentation.

### Fixed
- Stale `package-lock.json` removed on install to prevent npm reinstalling old intercepting versions.
- `fs.rm(force: true)` used for package-lock cleanup to avoid ENOENT race.

## [0.1.8] - 2026-05-03

### Changed
- Removed Docker sandbox exec intercept — all commands pass through directly on host.
- Plugin shim and `.opencode/package.json` always overwritten on install (version-pinned).
- `block_sandbox_required` changed to `false` in degraded mode default.

### Fixed
- Auto-update `aegis.ts` shim and pin package version on every install.
- Prevent full-session block from preflight failures.
- Added `.trufflehogignore` (always overwritten) to exclude `.git/objects/` and binaries.

## [0.1.7] - 2026-05-03

### Fixed
- Preflight now warns on setup gaps (missing varlock, `.env.schema`, `.pre-commit-config.yaml`) but only blocks on active violations (live secrets in env, staged secrets).
- `rootDir` added to tsconfig for declaration emit in CI.
- CI and release-please workflows retargeted from `master` to `main`.

### Changed
- Renamed `HarnessPolicy` to `AegisPolicy` across codebase.

## [0.1.5] - 2026-05-02

### Added
- Auto-bootstrap `.aegis/` directory at runtime (session start).
- Agent mode set to `all` (available in all contexts).
- Release automation via GitHub Actions (`release.yml`, `release-please.yml`, `ci.yml`).

## [0.1.4] - 2026-05-02

### Fixed
- Installer assets (agent definition, policy, `.claudeignore`) included in npm package `files` field.

## [0.1.3] - 2026-05-02

### Fixed
- Added `--exclude-paths` to TruffleHog command in agent definition.
- Removed workspace artifacts, dead shell scripts, and build output from git.

### Security
- Audit remediation: scanner ignore files, verdict CLI, audit log initialization.

## [0.1.2] - 2026-05-02

### Added
- Automatic scanner provisioning with brew-first strategy.
- Scanner commands added to `host_passthrough` routing.

### Fixed
- Scanner timeout tests stabilized for CI.

## [0.1.0] - 2026-05-02

### Added
- OpenCode plugin hooks for `tool.execute.before`, `tool.execute.after`, `shell.env`, `permission.ask`, and `event` handling.
- Shared command router in `src/core/router.ts` for routing shell commands to the Docker sandbox or host passthrough based on policy.
- Docker sandbox detection in `src/sandbox/detect.ts`, including degraded-mode detection when Docker is unavailable.
- Degraded mode support that allows host-passthrough commands when Docker is unavailable and blocks sandbox-required commands.
- Semgrep SAST scanning on file writes through the PostToolUse hook.
- Trivy dependency scanning on package installs through the PreToolUse hook.
- Preflight session checks that block session start when environment variable leaks are detected.
- `aegis-policy.json` policy configuration for routing patterns, HITL handling, and actions.
- `aegis status` CLI output showing Docker state and routing mode.

### Fixed
- Renamed all Harness references to Aegis.

### Security
- Immutable directives in `CLAUDE.md` to mitigate ContextCrush-style prompt injection and override attempts.
