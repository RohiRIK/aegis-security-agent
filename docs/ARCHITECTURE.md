# Aegis Security Agent — Architecture

Aegis is a scan-and-report orchestrator CLI (`aegis-security-agent`). It shells out to external scanners, runs built-in regex families in-process, de-duplicates their findings, and writes one canonical `aegis/v2` JSON report plus HTML / Markdown / SARIF renderings. It does not run a server, and it never blocks, gates or approves work.

This document describes the tree as it is today (version 1.0.0). Planned work (`explain` / `rules update`) is noted only as planned. The Claude Code plugin is in `plugin/` (see the README). The report schema is in [SCHEMA.md](SCHEMA.md). Command details live in [CLI.md](CLI.md); tool licences and network behaviour in [TOOLS.md](TOOLS.md).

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
│   ├── core/                    ← orchestrator (scanDirectory), finding types, de-dup, built-in patterns, rules-config, normalizers
│   ├── lib/                     ← scanner runner, provisioner, scan-cache, UI
│   ├── report/                  ← aegis/v2 document, HTML + Markdown renderers, catalog writer/reader
│   └── sarif/                   ← SARIF 2.1 builder
├── scanners-manifest.json       ← pinned Trivy / TruffleHog / Semgrep / zizmor versions (and hashes for binaries; published)
├── aegis-rules.json             ← this repo's own scan config (`scanners` + `exclude_paths`)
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

`aegis scan` parses flags (any usage error → exit 2 before anything runs), resolves the target, then `scanDirectory()` (`src/core/orchestrator.ts`) runs the selected external tools (Semgrep, Trivy, TruffleHog, zizmor, optional Gitleaks / njsscan) and the enabled built-in families **in parallel** (`Promise.all`), each external tool under its own timeout (`--timeout` overrides).

- Selection (`--scanners`, `--scanner-disable`, `--scanner-enable-all`, `aegis-rules.json` `enabled`) applies to every tool and family. Disabled → `skipped`.
- Detection: provisioned pin first, then `PATH` (`Bun.which`). Not installed → `skipped` with an install hint, not degraded.
- Timeout → `timeout`; unexpected exit code → `error` with the exit code and stderr tail. Both are **degraded** (named in `report.json`, `summary.json`, the HTML banner and the stderr summary) and contribute no findings. The process still exits 0, or 3 with `--strict-tools`.
- TruffleHog always gets `--no-update`, and `--no-verification` unless `--verify-secrets`.
- A tool that ran but reported its own problems (Semgrep's `errors[]`, e.g. files it could only partly parse) stays `ok` with a `warning`, shown in every report and in `summary.json`.
- SIGINT / SIGTERM to `aegis scan` stops every running tracked process group (tools, `git clone`, `--version` probes; SIGTERM, SIGKILL after 2 s; a second signal kills at once), removes a temp clone (cleanup is registered as soon as the directory is created), and exits 130 / 143. Tools and the clone run in their own process group, so without this an interrupted scan left Semgrep's workers, a temp clone, or a git process running.
- Findings on test / fixture / QA / benchmark / example paths, and on prose documents (Markdown and friends), are kept, marked `context`, and capped at `low`; a secret in a document keeps its severity (`src/core/path-context.ts`). A built-in rule reports at most 5 matches per rule per file and the run's `warning` says how many more there were.
- Findings are made root-relative, filtered by `exclude_paths` (from a trusted local `aegis-rules.json`; a cloned remote's file is ignored), then de-duplicated across tools (`src/core/dedupe.ts`, rules in [SCHEMA.md](SCHEMA.md#de-duplication)).
- Exit 0 if the scan ran; 2 on a usage error; 3 if it could not run (bad target, refused git URL, clone failure, size guard, unexpected throw) or, with `--strict-tools`, a tool failed.

Git URL handling, symlink canonicalization, temp-clone cleanup and cache rules are in [SECURITY-HARDENING.md](SECURITY-HARDENING.md).

### Report artifacts

`writeReportCatalog()` writes `~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/` (`AEGIS_HOME` overrides the root):

- `report.json` — canonical `aegis/v2` document ([SCHEMA.md](SCHEMA.md)); `aegis report <run>` re-renders from it
- `report.html` — self-contained HTML (severity heatmap, per-scanner cards, fix-guide column, CWE and contributing tools per finding, dark mode)
- `report.sarif` — SARIF 2.1.0 from `findingsToSarif`, one run per tool (see [SCHEMA.md](SCHEMA.md#sarif))
- `summary.json` — severity counts, totals, per-tool counts (`byTool`), each tool's status, and the `degraded`, `skipped`, `disabled` and `warnings` tool lists (see [SCHEMA.md](SCHEMA.md#summaryjson))

The `<YYYY-MM-DD>` and `<HHMMSS>` segments come from `Date.toISOString()` and are **UTC**. Intermediate catalog directories are `0700`; files are `0600`, so repo identity in the path is not world-listable. `resolveCatalogRun()` maps `latest`, `<repo>`, `<repo>/<date>[/<runId>]` or a path back to a run directory.

Internally each adapter emits a `NormalizedFinding` (`src/core/findings.ts`); the de-duplicator merges them and `toAegisFinding()` produces the public shape. The in-memory secret hash used for de-duplication is never serialized.

---

## 3. Scanner provisioning

Versions and (for binaries) sha256-pinned URLs live in `scanners-manifest.json`. Current pins: Trivy **0.70.0**, TruffleHog **3.95.2**, Semgrep **1.158.0**, zizmor **1.33.1**.

`aegis tools install [tool]` (no tool = all four) installs at the pin and never uses Homebrew:

1. Trivy and TruffleHog: download the platform archive, verify sha256, extract atomically into `~/.aegis/bin/<tool>/<version>/<platform>/` (`<AEGIS_HOME>/bin` by default, `AEGIS_TOOLS_DIR` overrides it; a temp file lock avoids concurrent downloads). A first install creates `AEGIS_HOME` at `0700`, so the catalog that shares it is not refused later. A failed download is an error that names the pin and suggests an unpinned build you can install yourself (`brew` on macOS, the release page elsewhere).
2. Semgrep and zizmor (`python-tool` entries): `pipx install <tool>==<pin>`, then `uv tool install <tool>==<pin>`, with pipx and uv pointed at `<tool root>/python/` so the commands land in `<tool root>/python/bin` (`src/lib/provisioner/python-tool.ts`). One of pipx or uv must be installed.
3. With `--ci`, the install fails unless the tool now resolving reports exactly the pin; without it, a mismatch is a warning.

`aegis tools status` lists state (`installed`, `system`, `outdated`, `not_installed`) and path. `aegis tools remove <tool>` deletes a provisioned tree. Auto-update before a scan is opt-in: exactly `AEGIS_TOOLS_AUTO_UPDATE=1` (tested); it also installs at the pin.

Gitleaks and njsscan are optional and not provisioned.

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
| `scan-cache/` | Legacy raw stdout cache. Aegis no longer reads or writes scanner results here; the cleanup path still purges old entries. |

Aegis does not write into `.opencode/`, hook directories, or a Docker sandbox. Those installers were removed.

---

## 5. Built-in scanners and rules

`src/core/patterns.ts` defines 114 regex rules in six families (counts from this tree): `custom-patterns` 35, `gitleaks-replacement` 33, `path-traversal` 11, `hardcoded-ip` 2, `weak-crypto` 15, `network-exposure` 18. Language selection is extension- and shebang-based; generic rules run on every included file. Entropy gates are per-rule (`minEntropy`); a config `entropy_threshold` only overrides rules that already have a gate.

A seventh, structural family, `agent-config` (15 rules, `src/core/agent-config.ts`, catalog in `agent-config-rules.ts`), parses agent configuration files (Claude settings, hooks, MCP server lists, SKILL.md/CLAUDE.md/AGENTS.md) and the scripts hooks run; `builtin-scan.ts` calls it from the same walk. Language selection is extension- and shebang-based; generic rules run on every included file. Entropy gates are per-rule (`minEntropy`); a config `entropy_threshold` only overrides rules that already have a gate.

Each rule's CWE ids and OWASP Top 10:2021 category live in `src/core/rule-taxonomy.ts`, keyed by ruleId; `scanContent` / `scanPath` copy them onto every finding. `rule-taxonomy.test.ts` fails when a rule has no entry or an entry names a removed rule, and keeps `CWE-798` limited to the secret family (path context reads it as "this is a secret").

A finding from any tool that has CWE ids but no OWASP label (Trivy, njsscan, zizmor, an unlabelled built-in rule) gets the OWASP Top 10:2021 categories of those CWEs from `src/core/cwe-owasp.ts`, applied by the orchestrator after path context and before de-duplication. A Trivy dependency finding is labelled A06 (Vulnerable and Outdated Components) first. A finding that already has OWASP labels (Semgrep, the built-in taxonomy) keeps them.

Rules that match on shape rather than a vendor prefix carry noise filters, kept in `patterns.ts` next to the rule:

- **`high-entropy-string-assignment`** skips a value that is a filesystem path, a camel-case API name, or a public-by-design value (an Ethereum address, an IPFS CIDv0, a Google OAuth client id, a `--flag=<number>` / `--flag=true|false` option) (`looksLikeIdentifier`). A flag with a random-looking value (`--password=Zq8vT2mKwRnL`) is not treated as public. The secret-like segment check runs first, so a lower-case absolute path such as `/tmp/<hex32>` is not hidden. A path is only skipped when none of its segments is secret-like: a hex or UUID segment of 16+ digits, a 16+ alphanumeric run with upper case, lower case and a digit, or a 16+ alphanumeric run in which fewer than 70% of the letters sit inside words (the last of these replaces a whole-segment 4.5 bits/char gate that fired on long file names). A path-shaped value that already has a hex or UUID segment skips the rule's 4.0 entropy gate (a hex string tops out at 4 bits/char); a bare hex assignment still uses it. Consequently, a path value with a UUID or hash segment assigned to a key-like name reports — a known false-positive tradeoff (prefer a missed path over a hidden key). A random run of lower-case letters only is a known miss.
- **`hardcoded-ipv4`** ignores a number that follows a browser User-Agent product token (`Chrome`, `Chromium`, `Edg`, `Edge`, `Firefox`, `Safari`, `Version`, `OPR`, `AppleWebKit`, `Gecko`, `Mozilla`, `CriOS`) and lines that read like versions, OIDs or SVG data. A real address after any other letter-slash (`host=foo/8.8.8.8`, `https://cdn.example.com/8.8.4.4/health`) still reports.
- **`weak-cipher-des`** accepts a bare quoted `"des"` only on a line that mentions a cipher, crypto, algorithm, encrypt, decrypt, key, mode, `getInstance`, `SecretKeyFactory`, `SecretKeySpec`, `createCipheriv`, `createDecipheriv`, `createCipher` or `createDecipher` (the token may appear anywhere on the line; `"des"` is also a French word). `des3`, `des-*`, Java `"DES/…"` and `"DESede"`, Python `DES.new(` / `DES3.new(` / `from Crypto.Cipher import DES`, Go `des.NewCipher(` / `des.NewTripleDESCipher(` / `"crypto/des"`, and `triple DES` always match.
- **`literal-traversal-path`** skips a literal only when it is the direct argument of `import(` / `require(`, or a module specifier (`import x from`, Sass `@use` / `@forward` / `@import`). A traversal later on the same line still reports. **`weak-hash-md5-broad`** / **`weak-hash-sha1-broad`** need a word boundary before `md5(` / `sha1(` (Terraform `filemd5()` is a change hash) and skip HMAC-SHA1. **`js-eval-on-runtime-value`** skips `new Function` with only string-literal arguments. **`shell-recursive-force-remove-root`** skips the package-manager cache cleanup `rm -rf /var/lib/apt/lists/*` and `/var/cache/{apt,apk,yum,dnf}/`.
- **`network-exposure`** (application-level network exposure, on by default). Most rules drop test paths outright; a finding on an example or docs path is capped at `low` like any other.
  - `bind-all-interfaces` (low): Node `listen(port, "0.0.0.0")`, Python `app.run(host="0.0.0.0")`, uvicorn / gunicorn / hypercorn / daphne / waitress / `flask run` with `--host` / `--bind` / `-b 0.0.0.0`, Django `runserver 0.0.0.0`, Go `ListenAndServe(":8080")` / `net.Listen("tcp", ":8080")` / gin `Run(":8080")`. Skipped in Dockerfiles, compose files, `*entrypoint*`, Procfiles, `k8s/`, `helm/`, `charts/`, `deploy/`, `.devcontainer/`, `.github/`, `.circleci/` and `.gitlab-ci.yml`, where 0.0.0.0 is required, and in tests and prose docs.
  - `flask-debug-enabled` (medium; high when the same call binds 0.0.0.0): `.run(... debug=True)`, `app.debug = True`, `app.config["DEBUG"] = True`. `asyncio.run(..., debug=True)` is skipped. `django-debug-true` (medium): `DEBUG = True` only in `settings.py`, `settings_<env>.py` or `settings/<env>.py`, never in local / dev / test / CI settings. `express-errorhandler-middleware` (low): `app.use(errorhandler())` from the npm package, skipped when the file mentions `NODE_ENV` or a `"development"` check.
  - CORS with credentials (a wildcard origin on its own is not reported): `cors-any-origin-with-credentials` (JS `origin: true` is high, `origin: "*"` medium, with `credentials: true` anywhere in the file), `cors-header-any-origin-with-credentials` (a raw `Access-Control-Allow-Origin` of `*` (medium) or the reflected request Origin (high), with `Access-Control-Allow-Credentials: true` in the file), `flask-cors-any-origin-with-credentials`, `starlette-cors-any-origin-with-credentials`, `django-cors-allow-all-with-credentials` and `go-cors-any-origin-with-credentials` (rs/cors `"*"` high, gin `AllowAllOrigins` medium).
  - `cleartext-http-request` (medium): an `http://` URL as the first argument of fetch / axios / got / ky / superagent / `http(s).get` / requests / httpx / urlopen / Go `http.Get` / `http.NewRequest` / jQuery, or as the value of a base-URL / API-URL / endpoint / webhook key. The host must be a dotted name with an alphabetic TLD, so loopback, IP literals and single-label service names never match; `.local`, `.internal`, `.lan`, `.test`, `.invalid`, `.localhost`, `.example` and example.com/.org/.net are skipped, as are XML namespace, `$schema`, w3.org, json-schema.org and purl.org lines, comments, tests and prose docs.
  - Cookie flags: `cookie-flag-disabled` (JS `secure: false` medium, `httpOnly: false` low; only in a file that sets cookies, and not on an SMTP / TLS / database / proxy / CSRF-token line), `python-cookie-flag-disabled` (`SESSION_COOKIE_SECURE = False` and friends, `set_cookie(..., secure=False)`; not in dev / test settings; `CSRF_COOKIE_HTTPONLY = False` is Django's default and is not reported), `go-cookie-flag-disabled` (in a file that uses `http.Cookie` or gorilla sessions).
  - SSRF shape (high): `ssrf-request-input-js`, `-python`, `-go`, `-dotnet`. An HTTP client call whose URL argument *starts with* request input on the same line: `req.query` / `req.body` / `req.params` / `ctx.request`, Flask / Django `request.args` / `GET` / `POST` / `form` / `json`, Go `r.URL.Query().Get` / `r.FormValue` / gin `c.Query`, ASP.NET `Request.Query[`. A fixed host with input only in the path is not reported; a URL copied into a variable first is a known miss.
  - Two rule fields support these: `requiresInFile` and `unlessInFile` are file-level gates checked once per file, for misconfigurations whose halves sit on different lines of one options object.
- Git is only ever run against a local checkout or a clone from an `http(s)`, `ssh` or `git` URL; `file://` and local paths are not git URLs (`isGitUrl`), so `protocol.file.allow=never` never blocks a supported source.

---

## 12. npm Publish Pipeline

All publishing lives in `.github/workflows/release-please.yml`. There is no tag-triggered `release.yml`. The workflow has one automatic path (a merged Release PR) and one manual fallback (the `publish-tag` job, below).

### Release Please (`release-please.yml`)

Runs on every push to `main` (Bun 1.4.5 is pinned for every job step):

1. A credentials check and `actions/create-github-app-token` mint a short-lived token for the `rohirik-release` GitHub App (`RELEASE_APP_CLIENT_ID` variable, `RELEASE_APP_PRIVATE_KEY` secret). Release Please uses that token so the Release PR it opens triggers CI; a missing credential fails the run instead of falling back to `GITHUB_TOKEN`.
2. `googleapis/release-please-action@v4` parses conventional commits and opens or updates a Release PR that bumps `package.json` and `CHANGELOG.md` (config in `release-please-config.json`, baseline in `.release-please-manifest.json`).
3. When the Release PR is merged, the same action creates the GitHub Release and tag.
4. **Only when the action's `release_created` output equals the string `'true'`** do the remaining steps run: checkout → setup Bun 1.4.5 → `bun install --frozen-lockfile` → version sync check → `bun test` → `bun run build` → `npm publish --access public` (using `NPM_TOKEN` from GitHub Secrets; skipped if that version is already on npm).

Every publish step is guarded with `if: ${{ steps.release.outputs.release_created == 'true' }}`. A bare `if: ${{ steps.release.outputs.… }}` is not safe, because action outputs are strings and the string `"false"` is truthy.

### Manual fallback (`publish-tag`)

If the automatic publish fails after the release and tag exist (for example an expired `NPM_TOKEN`), re-running that run does not help: Release Please reports `release_created` only once. Instead, run the workflow from the Actions tab (**Run workflow**) with the version (`1.0.0`, `v1.0.0` or the full tag `aegis-security-agent-v1.0.0`). The `publish-tag` job turns it into the release tag, checks out that tag with read-only permissions, confirms it matches `package.json`, then runs the same version sync, tests, build and publish-if-missing steps.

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
| 0.2.1 | Last 0.x on npm (2026-05-09). Security harness with hooks; no `aegis scan`. |
| 0.3.0 | Never published. Development line for the scanner. |
| 1.0.0 | First release of the orchestrator contract (`aegis/v2` report, CWE/OWASP mapping, Claude Code plugin). See the README's "Upgrading from 0.x". |
