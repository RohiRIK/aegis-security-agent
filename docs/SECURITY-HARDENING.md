# Scan-path hardening

Controls that apply to `aegis scan` today. Aegis reports findings; it does not block work. Mention of verdicts, hooks, or an OpenCode plugin in older discussions refers to removed features.

## Target resolution and path confinement

- Local targets are passed through `realpath` before scanners run, so the catalog `target` field and the scan root are the canonical path, not a symlink.
- `--subpath` is confined with `confineSubpath()`: both root and candidate are `realpath`'d, and the result must stay under the root. An escape fails the scan (exit 3).
- Git URLs are refused without `--allow-untrusted`. An allowed clone is `git clone --depth 1` into a `0700` temp directory; `--branch` is passed as a separate argv element (no shell). The URL is rejected if it contains `` ;&|`$\! `` or does not look like `http(s)` / `git` / `ssh` / `git@host:path`.
- Clone size is checked **after** the clone (`du -sm`) against `--max-repo-size-mb` (default 2048). A hostile repo can still use disk and bandwidth during the shallow clone; that is accepted.
- Temp clones are deleted in `finally`. Cleanup is also registered with the SIGINT / SIGTERM handler as soon as the directory is created, and `git clone` (and `du`) run in a tracked process group, so an interrupt during the clone does not leave the directory or the git process behind. `cleanupStaleClones()` removes `aegis-clone-*` directories older than 24 hours.

**Accepted residual:** only the top-level target is canonicalized. Symlinks *inside* the tree that point outside it are left to the scanners. Semgrep, Trivy `fs` and TruffleHog `filesystem` do not follow symlinked directories by default.

## Secret handling

- Normalized findings, `report.json`, HTML, Markdown, SARIF and `summary.json` must not contain raw secret values. TruffleHog and Gitleaks normalizers drop those fields (covered by tests). To de-duplicate the same credential across tools, the value is hashed (sha256) in memory; the hash is never serialized.
- Raw scanner output is never written to disk: it can hold plaintext secrets (TruffleHog), source snippets (Semgrep) or a hard-coded registry password (zizmor). Aegis 0.x kept some of it under `<cwd>/.aegis/scan-cache`; a scan deletes those old entries, unless that path goes through a symlink.
- TruffleHog runs with `--no-verification` by default, so candidate secrets are not sent to their providers. Only `aegis scan --verify-secrets` turns verification on (with a warning on stderr). `--no-update` is always passed so the binary cannot replace its sha256-pinned install. See [TOOLS.md](TOOLS.md#trufflehog).

## Command injection

Scanners and `git clone` are started with `Bun.spawn` and an argv array, not a shell.

## The scanned directory must not run code

The current directory is usually the repository being scanned, so nothing in it may configure the programs Aegis starts:

- **Bun.** `bin/aegis.ts`, the plugin, cron and Hermes launchers, the pre-commit hook and the compiled binaries start Bun without `bunfig.toml` (which can preload code) and without `.env`.
- **Git, called by Aegis.** File system monitor, hooks and `file://` remotes are off, and every `filter.*` command the repository configures is overridden with an empty one. If a filter name cannot be overridden, the report has no revision and `--diff` falls back to a full scan. Submodule work trees are not inspected. Only the clone of a git URL you gave may contact a remote: anywhere else git may not fetch, so a partial clone cannot make it run the command its own configuration names. The plugin's background scan follows the same rules.
- **Git, called by a scanner.** Semgrep lists files with `git`; every external tool gets the same monitor, hook and no-fetch settings through the environment. Content filters are not overridden there.
- **Repository files Aegis reads as configuration or manifests** must be regular files inside the target, up to 2 MB. A symlink that leaves the target, a device or a FIFO is refused.
- **Text from the repository** (file names, tool messages) has control and bidirectional characters replaced before it reaches the terminal or a Markdown report.

## Reports and permissions

- Catalog directories are `0700` from the leaf up through `AEGIS_HOME`, because the repo name and date are in the path. The check is never relaxed. Aegis creates a missing `AEGIS_HOME` at `0700` and tightens one (a plain `mkdir`, `0755`) that is empty, or holds only the tool directory `bin` (a real directory you own) when neither the folder nor `bin` is group/other-writable; one with any other entry, a group/other-writable one that is not empty, or a foreign-owned one, is refused with an error naming the folder, its mode and `chmod 700`. Because a folder with unknown entries is never chmod-ed, files someone else could have put there are not silently adopted.
- `aegis review note` drafts contain only validated fields: rule id, path and package must match strict character sets or are withheld, CWE ids must be `CWE-<n>`, and scanner prose is reduced to plain words with links removed and token-like strings and quoted literals of 4+ characters redacted. That redaction reduces the chance a scanner message carries a credential, but cannot rule it out. Secret-type findings (CWE-798/CWE-259 or from a secret scanner), Semgrep and njsscan findings, and Trivy misconfiguration findings never use the scanner's message: the rule id is used instead.
- Report files are `0600`, including `aegis scan --out` and `aegis report --output` files (an existing file is tightened too).
- Every interpolated value in the HTML report is passed through `escapeHtml`, and every Markdown table cell through `escapeMdCell` (backslash, pipe, backtick, `[ ] ( ) !`, `< >`, newlines, control characters).
- `aegis report` treats `report.json` as untrusted input: `parseReportDocument` rebuilds every field with its declared type (counts become non-negative integers, severity must be one of the five levels, lists are string arrays) before anything is rendered.
- A tool that exceeds its timeout is killed with its whole process group (SIGTERM, then SIGKILL after 2 s), so helper processes do not keep running after the scan reports `timeout`.

## Degraded scanners

Saved scan history and comparison are described in [Saved scan evidence](SAVED-SCAN-EVIDENCE.md). They do not gate a scan or make deployment claims.

A Semgrep, Trivy, TruffleHog, zizmor, Gitleaks or njsscan run that times out, exits with an unexpected code or prints something other than its JSON report contributes zero findings, is shown as `timeout` / `error` with its stderr, and is listed in `degraded` (`report.json`, `summary.json`, the HTML banner, the stderr summary). A tool that is not installed is listed in `skipped` with an install hint. Either gap is visible, not silent; `--strict-tools` turns a timeout or crash into exit 3. Because Aegis does not assign a verdict, a degraded dimension cannot be mistaken for a "clean" gate; consumers that fail a pipeline on counts must also look at `degraded`.

## Untrusted config

`aegis-rules.json`, `.aegisignore` and `.gitignore` are honoured only for a local target the operator pointed at. A cloned remote's files cannot disable scanners (external tools included), widen `exclude_paths` or hide paths from the built-in scan. For a local checkout you do not trust, `aegis scan --ignore-target-config` applies the same rule, `aegis:ignore` comments have no effect, and the external tools are told not to honour the target's own ignore files and comments where they have a switch for it. See [CLI.md](CLI.md#target-config-trust).
