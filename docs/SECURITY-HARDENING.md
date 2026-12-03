# Scan-path hardening

Controls that apply to `aegis scan` today. Aegis reports findings; it does not block work. Mention of verdicts, hooks, or an OpenCode plugin in older discussions refers to removed features.

## Target resolution and path confinement

- Local targets are passed through `realpath` before scanners run, so the catalog `target` field and the scan root are the canonical path, not a symlink.
- `--subpath` is confined with `confineSubpath()`: both root and candidate are `realpath`'d, and the result must stay under the root. An escape fails the scan (exit 3).
- Git URLs are refused without `--allow-untrusted`. A allowed clone is `git clone --depth 1` into a `0700` temp directory; `--branch` is passed as a separate argv element (no shell). The URL is rejected if it contains `` ;&|`$\! `` or does not look like `http(s)` / `git` / `ssh` / `git@host:path`.
- Clone size is checked **after** the clone (`du -sm`) against `--max-repo-size-mb` (default 2048). A hostile repo can still use disk and bandwidth during the shallow clone; that is accepted.
- Temp clones are deleted in `finally`. `cleanupStaleClones()` removes `aegis-clone-*` directories older than 24 hours.

**Accepted residual:** only the top-level target is canonicalized. Symlinks *inside* the tree that point outside it are left to the scanners. Semgrep, Trivy `fs` and TruffleHog `filesystem` do not follow symlinked directories by default.

## Secret handling

- Normalized findings, HTML, SARIF and `summary.json` must not contain raw secret values. TruffleHog and Gitleaks normalizers drop those fields (covered by tests).
- `wrapTrufflehog` never writes scanner stdout to the scan cache (TruffleHog `--json` embeds plaintext secrets). Gitleaks is likewise uncached.
- Semgrep and Trivy may cache stdout under `<cwd>/.aegis/scan-cache` at `0700` / `0600`. That cache can include code snippets and vulnerability detail, but is not used for secret scanners.
- **Today TruffleHog still runs with verification on**, so candidate secrets may be sent to the provider. 1.0 will default to `--no-verification` and `--no-update`. See [TOOLS.md](TOOLS.md#trufflehog).

## Command injection

Scanners and `git clone` are started with `Bun.spawn` and an argv array, not a shell.

## Reports and permissions

- Catalog directories are `0700` from the leaf up through `AEGIS_HOME`, because the repo name and date are in the path.
- Report files are `0600`.
- Every interpolated value in the HTML report is passed through `escapeHtml`.

## Degraded scanners

A missing or failed Semgrep, Trivy or TruffleHog contributes zero findings and is listed in `report.degraded`, the HTML banner and `summary.json`. That gap is visible, not silent. Because Aegis does not assign a verdict, a degraded dimension cannot be mistaken for a "clean" gate; consumers that fail a pipeline on counts must also look at `degraded`.

## Untrusted config

`aegis-rules.json` is honoured only for a local target the operator pointed at. A cloned remote's file cannot disable scanners or widen `exclude_paths`.
