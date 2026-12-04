# Scanner tools

What each tool does, how Aegis runs it today, licence, network use, and how to install it. Pins below are from `scanners-manifest.json` in this tree unless noted.

Aegis itself is MIT ([LICENSE](../LICENSE)).

## Core tools (provisioned by `aegis tools`)

`aegis tools install` (no arguments, or `--all`) installs **Trivy**, **TruffleHog**, **Semgrep** and **zizmor** at their manifest pins; `aegis tools install <name>` installs one. Homebrew is never used, so a Mac gets the pins too. See [CLI.md](CLI.md#aegis-tools---help) for flags and `AEGIS_TOOLS_DIR`.

A core tool that is not installed is reported as **skipped (not installed)** with an install hint; one that times out or crashes is **degraded** with its error. See [CLI.md](CLI.md#timeouts-crashes-and-missing-tools).

### Semgrep

- **What it does:** Static analysis of source code against rule packs.
- **How Aegis runs it today:** `semgrep scan --config=p/security-audit --config=p/secrets --config=p/javascript --json --metrics=off <dir>`. Only findings with Semgrep severity `ERROR` are kept. CWE and OWASP ids are read from each rule's metadata.
- **Licence:** The Semgrep engine is LGPL. Registry rules are fetched at runtime under the Semgrep Rules License; Aegis does not vendor rule text.
- **Network:** Downloads rule packs from the Semgrep registry when those configs are used. `--metrics=off` turns off Semgrep's usage metrics. Your source stays on the machine. Results may be cached under `<cwd>/.aegis/scan-cache` (`0700` / `0600`, TTL 10 minutes).
- **Install:** Manifest pin **1.158.0**: `pipx install semgrep==1.158.0`, falling back to `uv tool install semgrep==1.158.0`. Python tools are pinned **by version only**: there is no archive hash to check (unlike Trivy and TruffleHog), so integrity rests on PyPI and your pip configuration.
- **If missing:** **skipped (not installed)**, with the hint `aegis tools install semgrep`; other scanners still run.

### Trivy

- **What it does:** Looks up known vulnerabilities in lockfiles and images, and can also check IaC / misconfig (that mode is not enabled today).
- **How Aegis runs it today:** `trivy fs --scanners vuln --severity HIGH,CRITICAL --format json <dir>` — dependency CVEs at HIGH and CRITICAL only. Secret and misconfig scanners are not passed.
- **Licence:** Apache-2.0.
- **Network:** Downloads Trivy's vulnerability database. Your project is not uploaded. Stdout may be cached under `<cwd>/.aegis/scan-cache` (TTL 1 hour).
- **Install:** Manifest pin **0.70.0**, sha256-pinned GitHub release archives into `~/.aegis/bin/trivy/0.70.0/<platform>/`, on every platform (also when `brew` is present).
- **If missing:** **skipped (not installed)**. CWE ids come from Trivy's advisory data; the lockfile is the finding's `file`.

### TruffleHog

- **What it does:** Finds leaked credentials in files (and, in other modes, in git history).
- **How Aegis runs it:** `trufflehog filesystem --json --no-update --no-verification <path>`. `--no-update` is always passed. `--no-verification` is dropped only when you pass `aegis scan --verify-secrets`. With verification off every hit is HIGH; with it on, verified hits are CRITICAL. Raw secret values never enter a finding: the value is hashed in memory to de-duplicate against other secret scanners, and the hash is not written anywhere. This scanner's stdout is never written to the scan cache.
- **Licence:** AGPL-3.0. Aegis shells out to an external binary; it does not vendor TruffleHog source.
- **Network:** **Verification is off by default**, so no candidate secret is sent anywhere. Opt in with `aegis scan --verify-secrets`: TruffleHog then calls each provider's API with the candidate to check whether it still works. `--no-update` stops the official binary from self-updating in place, which would otherwise replace the sha256-pinned install.
- **Install:** Manifest pin **3.95.2**, sha256-pinned GitHub release archives into `~/.aegis/bin/trufflehog/3.95.2/<platform>/`, on every platform.
- **If missing:** **skipped (not installed)**.

## Built-in scanners (no extra install)

Five in-process regex families, 96 rules in this tree: `custom-patterns` (35), `gitleaks-replacement` (33), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15). The `custom-patterns` family includes three Apple-platform rules: hardened-runtime and App Sandbox temporary-exception entitlements (matched on the `<key>` line of an `.entitlements` or `.plist` file) and a Swift keychain item readable while the device is locked (`kSecAttrAccessibleAlways`). Configurable via `aegis-rules.json` (see [README](../README.md#rules-configuration-aegis-rulesjson)). No network. Matched values are not persisted in findings or reports.

## Optional tools already wired (not provisioned)

If the binary is on `PATH`, `aegis scan` runs it. If not, the scanner is marked **skipped** (not degraded). `aegis tools` will not install these.

| Tool | What Aegis uses it for | Licence |
|------|------------------------|---------|
| **Gitleaks** | Directory secret scan, default rule set. Raw secret fields are not copied into findings. | MIT |
| **njsscan** | Node.js SAST (express / template injection sinks). | Not bundled; see the project you install |

## zizmor

[zizmor](https://github.com/zizmorcore/zizmor) (MIT) audits GitHub Actions workflows, composite actions and Dependabot files. `aegis tools install` installs it at manifest pin **1.33.1** (`pipx install zizmor==1.33.1`, falling back to `uv tool install zizmor==1.33.1`; pinned by version only, like Semgrep), and `aegis tools status` reports it.

`aegis scan` runs `zizmor --format json-v1 --offline --no-progress --no-exit-codes --color never --min-severity low <target>` with a 60 s budget:

- **No network.** `--offline` turns off zizmor's online audits, so a `GH_TOKEN` / `GITHUB_TOKEN` in the environment is never used.
- **Regular persona, severity low and up.** Informational findings are dropped. zizmor's `High` / `Medium` / `Low` map to Aegis `high` / `medium` / `low`; its confidence is kept in the message.
- **Untrusted targets** (a git URL, or `--ignore-target-config`) also get `--no-config --no-ignores --collect=all`: the repo's `zizmor.yml`, its `# zizmor: ignore[...]` comments and its `.gitignore` cannot hide findings, as with `aegis-rules.json` and `.aegisignore`.
- **Findings** are `zizmor/<audit>` (for example `zizmor/template-injection`) at the audit's primary location. A few audits carry a CWE id: `template-injection` CWE-94, `hardcoded-container-credentials` CWE-798, `unpinned-uses` / `unpinned-images` CWE-829, `excessive-permissions` CWE-250, `artipacked` CWE-522. The fix names zizmor's suggested fix when it has one and links the audit's documentation.
- zizmor's JSON quotes the workflow text around each finding. Aegis never copies that text into a finding and never caches zizmor's output, since it can hold a hard-coded registry password.
- A target with no workflow, action or Dependabot file is a clean `ok` run ("no GitHub Actions workflows…"), not an error. A file zizmor could not parse is skipped by zizmor with a log line only; Aegis counts those and shows them as a warning on the run.

## Optional pre-commit snippet

Aegis no longer ships a `.pre-commit-config.yaml`. If you want a pre-commit hook, pin TruffleHog to the same version as the manifest and **turn verification off** (do not use `--only-verified` / `--results=verified`, which would hide everything when verification is disabled).

Copy [examples/pre-commit-trufflehog.yaml](examples/pre-commit-trufflehog.yaml) into your own `.pre-commit-config.yaml`, or:

```yaml
repos:
  - repo: https://github.com/trufflesecurity/trufflehog
    rev: v3.95.2
    hooks:
      - id: trufflehog
        name: TruffleHog secret scan
        entry: trufflehog git file://. --since-commit HEAD --fail --no-verification --no-update
        language: system
        pass_filenames: false
        stages: [pre-commit]
```

This requires the `trufflehog` binary 3.95.2 on `PATH` (`language: system`). `aegis tools install trufflehog` provisions that pin under `~/.aegis/bin`; put it on `PATH` (or use the full path) for the hook.
