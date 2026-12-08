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
- `wrapTrufflehog` never writes scanner stdout to the scan cache (TruffleHog `--json` embeds plaintext secrets). Gitleaks is likewise uncached, and so is zizmor (its JSON quotes workflow text, which can hold a hard-coded registry password; that text is never copied into a finding).
- No scanner is currently allowed to read or write the Aegis raw stdout cache. The legacy cleanup path remains active to purge old entries under `<cwd>/.aegis/scan-cache`, which may contain source snippets or vulnerability details.
- TruffleHog runs with `--no-verification` by default, so candidate secrets are not sent to their providers. Only `aegis scan --verify-secrets` turns verification on (with a warning on stderr). `--no-update` is always passed so the binary cannot replace its sha256-pinned install. See [TOOLS.md](TOOLS.md#trufflehog).

## Command injection

Scanners and `git clone` are started with `Bun.spawn` and an argv array, not a shell.

## Reports and permissions

- Catalog directories are `0700` from the leaf up through `AEGIS_HOME`, because the repo name and date are in the path. The check is never relaxed. Aegis creates a missing `AEGIS_HOME` at `0700` and tightens one (a plain `mkdir`, `0755`) that is empty, or holds only the tool directory `bin` (a real directory you own) when neither the folder nor `bin` is group/other-writable; one with any other entry, a group/other-writable one that is not empty, or a foreign-owned one, is refused with an error naming the folder, its mode and `chmod 700`. Because a folder with unknown entries is never chmod-ed, files someone else could have put there are not silently adopted.
- `aegis review note` drafts contain only validated fields: rule id, path and package must match strict character sets or are withheld, CWE ids must be `CWE-<n>`, and scanner prose is reduced to plain words with links removed and token-like strings and quoted literals of 4+ characters redacted. That redaction reduces the chance a scanner message carries a credential, but cannot rule it out. Secret-type findings (CWE-798/CWE-259 or from a secret scanner), Semgrep and njsscan findings, and Trivy misconfiguration findings never use the scanner's message: the rule id is used instead.
- Report files are `0600`, including `aegis scan --out` and `aegis report --output` files (an existing file is tightened too).
- Every interpolated value in the HTML report is passed through `escapeHtml`, and every Markdown table cell through `escapeMdCell` (backslash, pipe, backtick, `[ ] ( ) !`, `< >`, newlines).
- `aegis report` treats `report.json` as untrusted input: `parseReportDocument` rebuilds every field with its declared type (counts become non-negative integers, severity must be one of the five levels, lists are string arrays) before anything is rendered.
- A tool that exceeds its timeout is killed with its whole process group (SIGTERM, then SIGKILL after 2 s), so helper processes do not keep running after the scan reports `timeout`.

## Degraded scanners

Saved scan history and comparison are described in [Saved scan evidence](SAVED-SCAN-EVIDENCE.md). They do not gate a scan or make deployment claims.

A Semgrep, Trivy, TruffleHog, zizmor, Gitleaks or njsscan run that times out or exits with an unexpected code contributes zero findings, is shown as `timeout` / `error` with its stderr, and is listed in `degraded` (`report.json`, `summary.json`, the HTML banner, the stderr summary). A tool that is not installed is listed in `skipped` with an install hint. Either gap is visible, not silent; `--strict-tools` turns a timeout or crash into exit 3. Because Aegis does not assign a verdict, a degraded dimension cannot be mistaken for a "clean" gate; consumers that fail a pipeline on counts must also look at `degraded`.

## Untrusted config

`aegis-rules.json`, `.aegisignore` and `.gitignore` are honoured only for a local target the operator pointed at. A cloned remote's files cannot disable scanners (external tools included), widen `exclude_paths` or hide paths from the built-in scan. For a local checkout you do not trust, `aegis scan --ignore-target-config` applies the same rule. See [CLI.md](CLI.md#target-config-trust).
