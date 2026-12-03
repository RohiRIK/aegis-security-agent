# Scanner tools

What each tool does, how Aegis runs it today, licence, network use, and how to install it. Pins below are from `scanners-manifest.json` in this tree unless noted.

Aegis itself is MIT ([LICENSE](../LICENSE)).

## Core tools (provisioned by `aegis tools`)

`aegis tools install --all` or `--tool=<name>` can install **Trivy**, **TruffleHog** and **Semgrep** only. See [CLI.md](CLI.md#aegis-tools) for flags, Homebrew-vs-pin behaviour, and `AEGIS_TOOLS_DIR`.

### Semgrep

- **What it does:** Static analysis of source code against rule packs.
- **How Aegis runs it today:** `semgrep scan --config=p/security-audit --config=p/secrets --json <dir>`. Only findings with Semgrep severity `ERROR` are kept.
- **Licence:** The Semgrep engine is LGPL. Registry rules are fetched at runtime under the Semgrep Rules License; Aegis does not vendor rule text.
- **Network:** Downloads rule packs from the Semgrep registry when those configs are used. Your source stays on the machine. Results may be cached under `<cwd>/.aegis/scan-cache` (`0700` / `0600`, TTL 10 minutes).
- **Install:** Manifest pin **1.158.0**. `aegis tools` tries Homebrew first when `brew` is available, otherwise `pipx install semgrep==1.158.0`, then `uv tool install semgrep==1.158.0`.
- **If missing:** The scan is **degraded** for Semgrep; other scanners still run.

### Trivy

- **What it does:** Looks up known vulnerabilities in lockfiles and images, and can also check IaC / misconfig (that mode is not enabled today).
- **How Aegis runs it today:** `trivy fs --scanners vuln --severity HIGH,CRITICAL --format json <dir>` — dependency CVEs at HIGH and CRITICAL only. Secret and misconfig scanners are not passed.
- **Licence:** Apache-2.0.
- **Network:** Downloads Trivy's vulnerability database. Your project is not uploaded. Stdout may be cached under `<cwd>/.aegis/scan-cache` (TTL 1 hour).
- **Install:** Manifest pin **0.70.0**, sha256-pinned GitHub release archives into `~/.aegis/bin/trivy/0.70.0/<platform>/`, unless Homebrew is used (see CLI.md).
- **If missing:** **degraded**.

### TruffleHog

- **What it does:** Finds leaked credentials in files (and, in other modes, in git history).
- **How Aegis runs it today:** `trufflehog filesystem --json <path>`. There is **no** `--no-verification` and **no** `--no-update`. Verified hits are scored CRITICAL; pattern hits HIGH. Raw secret values are stripped from normalized findings and this scanner's stdout is never written to the scan cache.
- **Licence:** AGPL-3.0. Aegis shells out to an external binary; it does not vendor TruffleHog source.
- **Network:** **Today, verification is on:** for each candidate secret, TruffleHog may call that provider's API to check whether the credential still works. The official binary may also self-update in place, which can replace a sha256-pinned install. **Planned for 1.0:** verification off by default, and `--no-update` so the pin sticks. Until then, pass those flags yourself if you run TruffleHog outside Aegis, or use the [optional pre-commit snippet](#optional-pre-commit-snippet) below.
- **Install:** Manifest pin **3.95.2**, sha256-pinned GitHub release archives into `~/.aegis/bin/trufflehog/3.95.2/<platform>/`, unless Homebrew is used.
- **If missing:** **degraded**.

## Built-in scanners (no extra install)

Five in-process regex families, 87 rules in this tree: `custom-patterns` (28), `gitleaks-replacement` (31), `path-traversal` (11), `hardcoded-ip` (2), `weak-crypto` (15). Configurable via `aegis-rules.json` (see [README](../README.md#rules-configuration-aegis-rulesjson)). No network. Matched values are not persisted in findings or reports.

## Optional tools already wired (not provisioned)

If the binary is on `PATH`, `aegis scan` runs it. If not, the scanner is marked **skipped** (not degraded). `aegis tools` will not install these.

| Tool | What Aegis uses it for | Licence |
|------|------------------------|---------|
| **Gitleaks** | Directory secret scan, default rule set. Raw secret fields are not copied into findings. | MIT |
| **njsscan** | Node.js SAST (express / template injection sinks). | Not bundled; see the project you install |

## Planned core tool: zizmor

[zizmor](https://github.com/zizmorcore/zizmor) (MIT) checks GitHub Actions workflows. It is **not** invoked by `aegis scan` and is **not** part of `aegis tools install`. Wiring it in is planned for 1.0. You can install it yourself (`brew install zizmor`, or `uv tool install zizmor==1.33.1`) and run it standalone.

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

This requires the `trufflehog` binary 3.95.2 on `PATH` (`language: system`). It is not installed by `aegis install` (that command is gone) or by `aegis tools` unless you provision TruffleHog yourself.
