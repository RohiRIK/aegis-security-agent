# Aegis Security Agent — Architecture

Aegis is a scan-and-report orchestrator CLI (`aegis-security-agent`). It shells out to external scanners, runs built-in regex families in-process, and writes one HTML / SARIF / JSON report. It does not run a server, and it never blocks, gates or approves work.

This document describes the tree as it is today (package version 0.3.0, unpublished). Planned 1.0 work (merged schema, de-duplication, OWASP / CWE mapping, zizmor, plugin) is noted only as planned. Command details live in [CLI.md](CLI.md); tool licences and network behaviour in [TOOLS.md](TOOLS.md).

---

## 1. Package layout

```
aegis-security-agent/
├── dist/                        ← build output, not committed; published after prepack
│   └── cli/index.js             ← CLI entry (Bun ESM)
├── bin/
│   └── aegis.ts                 ← published shim (#!/usr/bin/env bun), imports ../dist/cli/index.js
├── src/
│   ├── cli/                     ← scan, tools, report, argv dispatch
│   ├── core/                    ← built-in patterns, rules-config, normalizers, optional adapters
│   ├── lib/                     ← scanner runner, provisioner, scan-cache, UI
│   ├── report/                  ← HTML + catalog writer
│   ├── sarif/                   ← SARIF 2.1 builder
│   └── events/                  ← leftover aegis/v1 types + emitEvent (see SIEM.md)
├── scanners-manifest.json       ← pinned Trivy / TruffleHog / Semgrep versions and hashes (published)
├── aegis-rules.json             ← example built-in config (see README for the `scanners` vs `custom_scanners` mismatch)
├── docs/agents/aegis.md         ← published analyst prompt
├── docs/skills/                 ← published guidance skills
├── skills/_advisory/            ← parked CommandPathSafety skill (not an active skill)
├── deploy/cron/                 ← optional cron wrapper
├── .claudeignore
└── .trufflehogignore
```

`package.json` `files`:

```json
["dist", "bin", "scanners-manifest.json", "docs/agents/aegis.md", "docs/skills", ".claudeignore", ".trufflehogignore"]
```

Source, tests, `.github/`, and most of `docs/` are not published. There are no runtime npm dependencies; Bun APIs and the external scanner binaries are the only runtime surface. Dev dependencies: `@types/bun`, `typescript`. `engines.bun` is `>=1.4.5`.

---

## 2. Scan pipeline

`aegis scan` resolves the target, then `scanDirectory()` runs Semgrep, Trivy, TruffleHog, the enabled built-in families, and optional Gitleaks / njsscan **in parallel** (`Promise.all`).

- Missing Semgrep / Trivy / TruffleHog → that tool is **degraded** (zero findings from it, named in `summary.json` and the HTML banner). The process still exits 0 if the run finished.
- Missing Gitleaks / njsscan → **skipped**, not degraded.
- Findings are concatenated. There is no de-duplication and no CWE / OWASP mapping.
- `exclude_paths` from a trusted local `aegis-rules.json` are applied to the built-in walk and then used to drop matching findings from every scanner. A cloned remote's rules file is not trusted (`trustTargetConfig` is true only when there was no temp clone).
- Exit 0 if the scan ran; exit 3 if it could not (bad target, refused git URL, clone failure, size guard, unexpected throw).

Git URL handling, symlink canonicalization, temp-clone cleanup and cache rules are in [SECURITY-HARDENING.md](SECURITY-HARDENING.md).

### Report artifacts

`writeReportCatalog()` writes `~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/` (`AEGIS_HOME` overrides the root):

- `report.html` — self-contained HTML (severity heatmap, per-scanner cards, fix-guide column, dark mode)
- `report.sarif` — SARIF 2.1.0 from `findingsToSarif`
- `summary.json` — `{ repo, target, date, commit, findings: <severity counts>, degraded }` (no `verdict` field)

The `<YYYY-MM-DD>` and `<HHMMSS>` segments come from `Date.toISOString()` and are **UTC**. Intermediate catalog directories are `0700`; files are `0600`, so repo identity in the path is not world-listable.

Today's finding object (`NormalizedFinding`) has `scanner`, `ruleId`, `message`, `severity`, optional `location` (`file`, `startLine`, `endLine`), `package`, `fingerprint`, and `fix`. The planned 1.0 `aegis/v2` schema (CWE / OWASP arrays, multi-tool fingerprints, etc.) is not implemented.

---

## 3. Scanner provisioning

Versions and (for binaries) sha256-pinned URLs live in `scanners-manifest.json`. Current pins: Trivy **0.70.0**, TruffleHog **3.95.2**, Semgrep **1.158.0**.

`aegis tools install`:

1. If `brew` is on `PATH`, use Homebrew (`brew list` then `upgrade` or `install`). This can install brew's latest, not the manifest pin.
2. Otherwise, for Trivy and TruffleHog: download the platform archive, verify sha256, extract atomically into `~/.aegis/bin/<tool>/<version>/<platform>/` (`AEGIS_TOOLS_DIR` overrides the `bin` root; a temp file lock avoids concurrent downloads).
3. For Semgrep: `pipx install semgrep==<pin>`, then `uv tool install semgrep==<pin>`.

`aegis tools status` / `aegis status` lists state (`installed`, `system`, `outdated`, `not_installed`) and path. `aegis tools remove --tool=<name>` deletes a provisioned tree. Auto-update is opt-in: `AEGIS_TOOLS_AUTO_UPDATE=1`.

zizmor, Gitleaks and njsscan are not in the manifest or the install command.

---

## 4. Runtime directories

### Global: `~/.aegis/` (or `AEGIS_HOME`)

| Path | Role |
|------|------|
| `<repo>/<YYYY-MM-DD>/<HHMMSS>/` | Catalog for one scan (UTC date and time) |
| `bin/<tool>/<version>/<platform>/` | Provisioned Trivy / TruffleHog |
| `cron.log`, `cron.lock` | Cron wrapper log and `flock` file, when you use it |

### Per working directory: `<cwd>/.aegis/`

| Path | Role |
|------|------|
| `scan-cache/` | Semgrep and Trivy stdout cache (`0700` / `0600`). TruffleHog is never cached. |
| `audit.jsonl` | **Not written by `aegis scan`.** Legacy `aegis/v1` log still understood by `aegis report`. |

Aegis does not write into `.opencode/`, hook directories, or a Docker sandbox. Those installers were removed.

---

## 5. Built-in scanners and rules

`src/core/patterns.ts` defines 87 rules in five families (counts from this tree): `custom-patterns` 28, `gitleaks-replacement` 31, `path-traversal` 11, `hardcoded-ip` 2, `weak-crypto` 15. Language selection is extension- and shebang-based; generic rules run on every included file. Entropy gates are per-rule (`minEntropy`); a config `entropy_threshold` only overrides rules that already have a gate.

---

## 12. npm Publish Pipeline

There is a single release path: `.github/workflows/release-please.yml`. There is no tag-triggered `release.yml` and no manual tag push.

### Release Please (`release-please.yml`)

Runs on every push to `main` (Bun 1.4.5 is pinned for every job step):

1. `googleapis/release-please-action@v4` parses conventional commits and opens or updates a Release PR that bumps `package.json` and `CHANGELOG.md` (config in `release-please-config.json`, baseline in `.release-please-manifest.json`).
2. When the Release PR is merged, the same action creates the GitHub Release and tag.
3. **Only when the action's `release_created` output equals the string `'true'`** do the remaining steps run: checkout → setup Bun 1.4.5 → `bun install --frozen-lockfile` → version sync check → `bun test` → `bun run build` → `npm publish --access public` (using `NPM_TOKEN` from GitHub Secrets; skipped if that version is already on npm).

Every publish step is guarded with `if: ${{ steps.release.outputs.release_created == 'true' }}`. A bare `if: ${{ steps.release.outputs.… }}` is not safe, because action outputs are strings and the string `"false"` is truthy.

`bun run build` compiles `src/cli/index.ts` → `dist/cli/index.js` (ESM, Bun target) and emits TypeScript declarations via `tsc --emitDeclarationOnly`. `dist/` is not committed; `prepack` and `prepublishOnly` both build it.

### CI workflow (`ci.yml`)

Runs on every push to `main` and every pull request, with read-only permissions (`contents: read`) and Bun 1.4.5:

The `test` job:

```
checkout → setup Bun → bun install --frozen-lockfile → bunx tsc --noEmit → version sync → bun test → bun run build
```

A second job, `docs-sync`, fails when `src/cli/**` changes in a pull request (or a push) without a corresponding change to `README.md`, `docs/`, or `CHANGELOG.md`, unless the pull request has the `docs-skip` label. It does not use `pull_request_target`. See [CONTRIBUTING.md](../CONTRIBUTING.md).

---

## Versioning

| Version | Status |
|---------|--------|
| 0.2.1 | Latest on npm (2026-05-09). No `aegis scan`. |
| 0.3.0 | Version in this repository. Unpublished. Headless `aegis scan` and built-in scanners live here. |
| 1.0.0 | Planned release of the orchestrator contract (new schema, plugin, TruffleHog verification off by default). Not cut yet. |
