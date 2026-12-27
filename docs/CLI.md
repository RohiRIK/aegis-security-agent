# CLI reference

This reference follows the source tree. Check `aegis --version` before comparing it with an installed package. Help text below is the literal output of `aegis --help`, `aegis scan --help`, `aegis report --help` and `aegis tools --help`, with the banner and ANSI colours omitted.

The binary is `bin/aegis.ts` (it starts with `#!/bin/sh` and re-executes itself with `bun --no-env-file --config=/dev/null`, so a `bunfig.toml` or `.env` in the current directory cannot change Aegis; if Bun is missing or older than 1.4.5 it says so and exits 127) and loads `dist/cli/index.js`, so either run `bun src/cli/index.ts …` from a clone or build first and use `bin/aegis.ts …`, or install the package and use `aegis`.

## `aegis --help`

```
  Usage
    aegis <command> [flags]

  Commands
    scan     Run the scanners on a directory or git URL and catalog the report (never blocks)
    check    Experimental: check only staged Git content with built-in rules
    hook     Experimental: opt in to the staged pre-commit check
    report   Render a catalogued scan as html, md, sarif or json
    history  List private saved scan references
    compare  Inspect a timeline of selected saved scans
    review   Inspect provenance, prioritize findings, or draft a private note
    tools    Install (at pinned versions), show the status of, or remove scanner tools
    help     Show this help, or aegis help <command> for one command

  Flags
    --version, -V  Print the Aegis version and the commit it was built from
    --help, -h     Show this help

  Run aegis <command> --help for that command's flags.
  Every --flag <value> also accepts --flag=<value>.
```

`aegis --version` prints the version and the commit, e.g. `1.0.0 (abc1234)`, so an npm package, a plugin marketplace clone and a dev checkout that share a version can be told apart. The npm package and compiled binaries embed the commit at build time (`scripts/build.ts`); a source checkout asks git for its own `HEAD`; otherwise it prints `1.0.0 (commit unknown)`.

`aegis` with no arguments prints the same help and exits 0. `aegis help <command>` is the same as `aegis <command> --help`. An unknown command (also after `help`) prints an error and exits **2**. The old top-level `aegis status` alias is gone; use `aegis tools status`.

`aegis --version` also works as `-V` and `aegis version`; it prints on stdout and exits 0.

### Conventions for every command

- Every flag that takes a value accepts both `--flag value` and `--flag=value` (split at the first `=`). Short flags (`-o`, `-t`, `-f`) take the value as the next argument only.
- Colour: ANSI colour codes are written only when stdout is a terminal. `NO_COLOR` (any non-empty value) turns them off, and `FORCE_COLOR` (anything but empty or `0`) turns them on, for example in a CI log that renders colour.
- Help goes to stdout and exits 0. Errors and progress go to stderr. Machine-readable output (`scan --json`, `scan --summary`, `report`) is the only thing on stdout.

## Staged check

**Experimental.** Read the [known limits](#known-limits) before you depend on it.

`aegis check --staged [--json]` reads the regular-file Git blobs selected
for the commit, not their working-tree counterparts. It checks whole staged
text files, not just added lines. Binary files are counted as out of scope and
deleted files are ignored. Unmerged or unsupported entries, unreadable content
and budget limits make coverage incomplete.

The default staged profile runs only built-in text rules. It never downloads
anything, installs a hook, or applies target-specific overrides. Optional npm
advisory scanning is described below; other language packs are not included.
Neither mode changes the working tree or Git index.

Exit codes: **0** passed this profile; **1** high/critical finding (blocked);
**2** invalid usage; **3** incomplete coverage. If a run has both a blocking
finding and coverage gaps, exit 1 takes precedence and JSON retains the gaps.
The existing diff scan is unchanged and is not a substitute for staged checking.

### Offline npm advisory check

Choose how to check dependencies from the Staged Git index:

- **Built-in:** add `--npm-cache /absolute/cache --npm-manifest-sha256 SHA256`.
  No separate scanner or runtime dependency is installed. This uses a prepared,
  authenticated local advisory snapshot, not a live registry audit.
- **Installed Trivy:** add `--npm-engine trivy --npm-trivy /absolute/trivy
  --npm-cache /absolute/trivy-cache`. Use a trusted binary and a fresh local
  Trivy database outside the checkout. Aegis isolates the staged lockfile and
  disables updates, telemetry, and repository-supplied scanner settings.

Selecting either engine makes its coverage mandatory. Neither downloads a
database or falls back to the other engine. If coverage is incomplete, the
check cannot pass. Without an engine, the JSON pack remains `not-run`; the
optional `--require-pack npm-advisory` then returns exit 3. The installed hook
continues to use text rules only.

Both modes intentionally cover canonical public npm registry entries in
staged version-3 lockfiles. In the tested Trivy 0.70.0, `package-lock.json`
was covered but `npm-shrinkwrap.json` returned incomplete. For shrinkwrap,
select the built-in matcher; there is no silent fallback. Workspaces, aliases, prerelease versions, unsupported
lock formats, or a changed manifest without a matching staged lock are not
treated as clean. JSON includes the engine and a digest of the staged input, not
a guarantee about unstaged files or the freshness of upstream advisories.
See [Offline npm evidence](./STAGED-NPM-EVIDENCE.md) for the data format.

### Opt-in pre-commit hook

Run `aegis hook install --launcher /absolute/path/to/aegis` from the root of
a regular Git checkout. Use a stable, trusted Aegis launcher from outside the
checkout, not a one-off npm cache path. The hook uses the absolute Bun and Aegis
paths so Git clients need not find Bun on PATH. If either moves, commits fail
until you reinstall the hook or remove it.

The installer does not overwrite existing hooks, follow an alternate hooks
directory, or support linked worktrees or submodules. If you already have a
hook manager, integrate `aegis check --staged` using that manager instead.
Aegis only installs the hook when asked. The hook never downloads anything or
changes code, and a blocked or incomplete check prevents the commit. To remove
it, inspect the file and delete only the Aegis-managed pre-commit hook.

In `.env` and YAML files, a value with or without quotes is blocked when its name ends in a secret word (`STRIPE_SECRET_KEY`, `apiKey`, `DB_PASSWORD`) and the value looks random. A literal default after an environment lookup (`process.env.TOKEN || "…"`) is blocked on the same terms. A comment such as `// example` after a secret does not hide it.

### Known limits

A pass does not mean the commit holds no secret, and a block does not always mean there is a problem:

- Secrets it can miss: short or word-like passwords, names that do not end in a secret word (`API_KEY_PROD`), a name and its value on separate lines (Kubernetes `name:` / `value:`), values inside `{ … }` in YAML, and secrets inside a comment that calls them an example. Findings in test and example paths are lowered and do not block.
- It can stop a commit that is fine, because a rule can match something harmless. Git's `--no-verify` is then the only way past the hook.
- It lists at most five matches of one rule in a file. Further medium or lower matches are counted but do not stop the commit. If a high or critical match is left out, the check does not pass.
- Git does not run `pre-commit` for a merge without conflicts or for a cherry-pick, so content can arrive that way unchecked. A `core.hooksPath` set after the install turns the hook off.

## `aegis scan --help`

```
  Usage
    aegis scan [path|git-url] [options]

  Target
    --target, -t <path|git-url>  Target to scan (default: current directory)
    --branch <name>              Git branch to check out (git URLs only)
    --subpath <dir>              Limit scan to a subdirectory within the target
    --allow-untrusted            Allow scanning untrusted git URLs (shallow clone to tmp)
    --max-repo-size-mb <N>       Max size for cloned repos in MB (default: 2048)
    --diff[=<ref>]               Scan only files changed vs <ref> (default: merge-base with the default branch), plus uncommitted and untracked files

  Scanners
    --scanners <a,b>             Run only these tools/built-in families
    --scanner-disable <a,b>      Do not run these tools/built-in families
    --scanner-enable-all         Override enabled:false in aegis-rules.json
    --timeout <seconds>          Per-tool timeout (default: semgrep 120, trivy 60, trufflehog 90, zizmor 60; max 86400)
    --ignore-target-config       Ignore the target's aegis-rules.json, .aegisignore and .gitignore (always ignored for git URLs)
    --verify-secrets             Opt in: let TruffleHog check candidate secrets with their providers (off by default)
    --strict-tools               Exit 3 if any tool timed out or crashed

  Output
    --out, -o <file>             Also write a report (mode 0600); format from extension: .html .md .sarif .json
    --no-catalog                 Skip saving the run to the ~/.aegis catalog
    --json                       Print the aegis/v2 report JSON to stdout
    --summary                    Print a short JSON summary (counts, tool status, catalog path) to stdout
    --help, -h                   Show this help

  Names semgrep, trivy, trufflehog, zizmor, gitleaks, njsscan, custom-patterns, gitleaks-replacement, path-traversal, hardcoded-ip, weak-crypto, network-exposure, agent-config
  Exit  0 scan ran (whatever it found) · 2 usage error · 3 could not run, or a tool failed with --strict-tools · 130/143 interrupted
```

A positional non-flag argument is the target (same as `--target`). A second positional, an unknown flag, a flag missing its value, a bad `--timeout` / `--max-repo-size-mb`, or an unknown name in `--scanners` / `--scanner-disable` is a usage error (exit 2) and nothing is scanned.

### Diff mode (`--diff`)

`--diff` scans only the files that changed: everything committed since the merge-base of `HEAD` and the base ref, staged and unstaged edits, and untracked files that `.gitignore` does not hide. Deleted files are left out. The base is the branch `origin/HEAD` points at, else the first of `origin/main`, `origin/master`, `main`, `master` that exists; `--diff=<ref>` names it instead (any commit-ish: `--diff=develop`, `--diff=HEAD~3`, `--diff=v1.2.0`; the merge-base with it is used). The base is given only with `=`: a separate word after a bare `--diff` is the target, so `aegis scan --diff ./app` scans the changes under `./app`. A ref that starts with `-` is a usage error. With `--subpath`, only changes under that subdirectory count.

What each tool does with a diff:

| Tool | In diff mode |
|------|--------------|
| Built-in families | Read only the changed files; every other filter (ignore rules, size, binary, lockfiles) still applies |
| Semgrep | Runs on the changed files only, or on the whole target when more than 1000 files changed |
| TruffleHog | Runs on the changed files only, so a secret added in the change is still checked |
| Trivy | Lockfiles and manifests describe the whole dependency tree, so Trivy runs on the whole target, but **only when a manifest or lockfile changed** (`package.json`, any lockfile, `go.mod`, `pyproject.toml`, `requirements*.txt`, `pom.xml`, …); otherwise it is skipped with that reason |
| Gitleaks, njsscan | Skipped (they take one directory only) |

A skipped tool shows `skipped` with a reason starting `diff mode:`, and the report's Coverage section states the mode, base ref, merge-base and number of changed files, so a short diff report is not mistaken for a clean full scan. When a diff is impossible (the target is not in a git work tree, the repo has no commits, no default branch is found, the ref does not resolve, or the target is a git URL, which is a depth-1 clone) Aegis prints a warning and scans the whole target; `coverage.fallbackReason` says why. Diff mode never changes the exit code.

### Scanner selection

`--scanners`, `--scanner-disable` and `--scanner-enable-all` apply to **every** tool and built-in family by name: `semgrep`, `trivy`, `trufflehog`, `zizmor`, `gitleaks`, `njsscan`, `custom-patterns`, `gitleaks-replacement`, `path-traversal`, `hardcoded-ip`, `weak-crypto`, `network-exposure`, `agent-config`. A tool that is turned off is shown as `skipped` with the switch that did it: `disabled by --scanner-disable`, `not selected: --scanners lists only …`, or `disabled by the target's aegis-rules.json` (only when that file was honoured). The report's Coverage section records the selection and whether the target's configuration was read (`honoured`, or ignored by `--ignore-target-config` or because the target is a cloned git URL).

Precedence: `--scanner-disable` > `--scanners` > `--scanner-enable-all` > `aegis-rules.json` `enabled` > default on.

### Timeouts, crashes and missing tools

- Every tool runs in parallel under its own budget: Semgrep 120 s, Trivy 60 s, TruffleHog 90 s, zizmor 60 s, Gitleaks 90 s, njsscan 120 s. `--timeout <seconds>` replaces the budget for every external tool (values above 86400 are clamped to 86400). The built-in families have no timeout.
- A tool that runs past its budget is killed and reported as `timeout`. Each tool runs in its own process group: the group gets SIGTERM, and SIGKILL two seconds later if anything is still alive, so helper processes (Semgrep's workers) do not outlive the scan. A tool that exits with an unexpected code (anything other than 0, or 0/1 for Semgrep and njsscan; zizmor's exit 3 "no inputs collected" is not an error) is reported as `error` with its exit code and the last lines of its stderr, and its output is not parsed. Both are listed in `degraded` and in the summary line. The scan still exits 0 unless you pass `--strict-tools`.
- A tool that ran but found no input of its kind is `nothing-to-scan`, not `ok`: Trivy when it finds no lockfile with packages and no Terraform, CloudFormation, Kubernetes, Helm or Dockerfile; zizmor when there are no workflows, actions or Dependabot files. Its `detail` says what was missing, and Coverage lists it under "Nothing to scan" instead of "Tools run".
- A tool that is not installed is `skipped (not installed)` with an install hint (`aegis tools install <name>` for the core tools). It is listed in `skipped`, not `degraded`. After an Aegis update, an older Trivy or TruffleHog that Aegis installed is not run: the tool is skipped, or a copy on `PATH` is used instead. An older Semgrep or zizmor that Aegis installed still runs. In each case the report has a warning, and stderr names every scanner that is behind with one command to update them.
- Detection: the copy `aegis tools install` put under the tool root (`<AEGIS_HOME>/bin`, or `AEGIS_TOOLS_DIR`) first, then `PATH`. That covers Trivy and TruffleHog (`<root>/<tool>/<version>/<platform>/`) and Semgrep and zizmor (`<root>/python/bin/`). Gitleaks and njsscan are optional and only found on `PATH`.

### TruffleHog verification

TruffleHog always runs with `--no-update`, so it cannot replace its own sha256-pinned binary. It also runs with `--no-verification` **unless you pass `--verify-secrets`**. With verification off (the default), no candidate secret leaves the machine and every TruffleHog hit is HIGH. `--verify-secrets` lets TruffleHog call each provider's API with the candidate secret; verified hits become CRITICAL. Aegis prints a warning to stderr when the flag is used.

### Scan behaviour

- Local path: used in place. The target is `realpath`'d. `aegis-rules.json` and `.aegisignore` at the target root are honoured unless you pass `--ignore-target-config` (see [Target config trust](#target-config-trust) and the [README](../README.md#rules-configuration-aegis-rulesjson)).
- Git URL (`http(s)`, `git://`, `ssh://`, or `git@host:path`): refused unless `--allow-untrusted`. Then a shallow clone (`--depth 1`) into a `0700` temp directory, optional `--branch` / `--subpath` (confined to the clone root), size check after clone (default 2048 MB), cleanup in `finally`, plus a sweep of `aegis-clone-*` temp dirs older than 24 hours. The `git clone` process is tracked with the scanners, and temp-clone cleanup is registered as soon as the directory is created, so SIGINT / SIGTERM during the clone stops git and removes the directory. The clone's own `aegis-rules.json` and `.aegisignore` are ignored.
- File paths in findings are made relative to the scan root, then `exclude_paths` is applied and findings are de-duplicated across tools (see [SCHEMA.md](SCHEMA.md#de-duplication)).
- Catalog (unless `--no-catalog`): `~/.aegis/<repo>/<YYYY-MM-DD>/<HHMMSS>/` containing `report.json`, `report.html`, `report.sarif` and `summary.json`. The date and `HHMMSS` segments are **UTC**. Override the root with `AEGIS_HOME`. The root must be private (a directory you own, mode `0700`): Aegis creates it at `0700` when it is missing, and tightens a folder you made with a plain `mkdir` (`0755`) that is empty **or, for the default `AEGIS_HOME` when `AEGIS_TOOLS_DIR` is unset, holds only the tool directory `bin`** (a real directory you own, e.g. from an earlier `aegis tools install`, with neither the folder nor `bin` is group/other-writable) to `0700`, saying so on stderr. Any other folder that is not private stops the scan with exit 3 and an error that names the folder, its mode and the fix, e.g. `catalog directory /path is not private (mode 0755); Aegis needs mode 0700. Fix it with: chmod 700 /path`.
- `--out <file>` writes one more report; the format comes from the extension (`.md`/`.markdown`, `.sarif`, `.json`, anything else HTML). The file is created with mode `0600`, and an existing file is tightened to `0600`, like the catalog. `aegis report --output` does the same.
- Findings on test, fixture, QA, benchmark, example and prose-document paths are kept but marked `context: test|example|docs` and capped at `low` (a secret in a document keeps its severity) (the tool's severity stays in `originalSeverity`); see [SCHEMA.md](SCHEMA.md#path-context).
- A tool that ran but reported its own problems stays `ok` and gets a `warning`, printed on stderr and kept in every report. For Semgrep it names files it could only partly parse. For a built-in family it names the rules that hit the cap of 5 reported matches per rule per file, with the number of matches left out, and says when the 2000-finding cap cut the walk short (on the families whose findings filled the cap, not on every family). A run whose built-in walk read **no** file at all carries a warning on every built-in family, because an empty result is not a clean one.
- `--json` writes the `aegis/v2` report document ([SCHEMA.md](SCHEMA.md)) to stdout. Without `--json` or `--summary`, a one-line summary plus one line per failed or not-installed tool goes to stderr.
- `--summary` writes the content of `summary.json` (see [SCHEMA.md](SCHEMA.md)) to stdout, plus `catalogPath` (the run directory, or `null` with `--no-catalog`), `outPath` when `--out` was given, and `notice` when no external scanner ran. It is the small, stable output for agents, hooks and CI scripts (`jq '.findings.critical'`). `--json` and `--summary` together are a usage error.
- When **no** external tool ran (none installed, or none selected), stderr gets a `WARNING: no external scanner ran` line, in both modes: the result is then built-in pattern checks only and is weak evidence of a clean tree.

### Target config trust

A scan target is attacker-controlled input whenever you scan code you did not write, and two files inside it can change what Aegis reports: `aegis-rules.json` (can disable tools and built-in families, pin severities, widen `exclude_paths`) and `.aegisignore` (hides paths from the built-in scanners). The target's `.gitignore` is read by the built-in walker too, as a build-output filter, under the same rule: it is honoured only for a trusted local target. There, `!` negation and a leading `/` work as in git, and a file git tracks (`git ls-files`) is never hidden by it, so an allowlist `.gitignore` (`/*` then `!/src/`) does not hide a committed tree. If the built-in walk still reads no file, every built-in family carries a warning that says so and how many paths the ignore rules hid.

| Target | `aegis-rules.json` | `.aegisignore` | `.gitignore` |
|--------|--------------------|----------------|--------------|
| Local path | honoured | honoured | honoured |
| Local path with `--ignore-target-config` | ignored | ignored | ignored |
| Git URL (`--allow-untrusted`) | always ignored | always ignored | always ignored |

An `aegis-rules.json` that is not valid JSON, is not an object, is larger than 2 MB or links outside the target is not used: the scan runs with the defaults, prints a warning, and the report's Coverage section says so (`targetConfig: "invalid-rules"`). A key or scanner name Aegis does not know is named in a warning; the rest of the file applies.

Use `--ignore-target-config` for a local checkout of a repo you do not trust (a PR from a fork, a vendor drop), so the repo cannot silence the scan that judges it. For such a target, and for a git URL, the external tools do not honour the target's own settings either: Semgrep ignores `nosemgrep` comments and `.semgrepignore`, zizmor ignores its config and ignore comments, Trivy, Gitleaks and njsscan run outside the target so they do not pick up `trivy.yaml` or `.trivyignore`, and Gitleaks uses its default rules instead of the target's `.gitleaks.toml` and ignores `gitleaks:allow`. `aegis:ignore` comments have no effect on the built-in rules. Some gaps remain because the tools have no switch for them: `trufflehog:ignore` and `trivy:ignore` comments, a `.njsscan` file, and a `.gitleaksignore` in the target's root (its entries must name the absolute path of the file, and the report warns when there is one). Semgrep also skips untracked files that `.gitignore` hides. The flags (`--scanners`, `--scanner-disable`) are not affected: they come from you, not from the target.

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | The scan ran, including when it found issues and when a tool was skipped, timed out or crashed |
| 2 | Usage error: unknown command or flag, missing or invalid flag value, unknown scanner name |
| 3 | The scan could not run (bad target, `--subpath` escape, refused git URL, clone failure, size guard, runtime error), or `--strict-tools` was given and a tool timed out or crashed |
| 130 / 143 | Interrupted by SIGINT (Ctrl-C) / SIGTERM. Every running tracked process group is stopped first (tools, `git clone`, `--version` probes; SIGTERM, then SIGKILL after 2 s), and a temp clone is removed |

There is no verdict exit code and no `--fail-on`.

## `aegis report --help`

```
  Usage
    aegis report <run> [--format html|md|sarif|json] [--output <file>] [--min-severity <sev>] [--limit <n>]

  <run>
    latest                    Newest catalogued scan
    <repo>                    That repo's newest scan
    <repo>/<date>[/<runId>]   A specific scan (date and runId are UTC)
    <path>                    A run directory or its report.json

  Options
    --format, -f <fmt>        html | md | sarif | json (default: md)
    --output, -o <file>       Write to a file instead of stdout
    --min-severity <sev>      List only critical | high | medium | low | info and worse
    --limit <n>               List at most n findings, worst first
                              (counts in the header always cover the whole scan)
    --help, -h                Show this help
```

`aegis report` re-renders a catalogued scan from its `report.json`; it does not re-run any tool. Formats: `md` (default, GitHub-flavoured tables), `html` (the same self-contained page `scan` writes), `sarif` (SARIF 2.1.0) and `json` (the `aegis/v2` document as stored).

`--min-severity` and `--limit` narrow the **listed** findings in every format: only findings at that severity or worse, worst first, at most `n`. The severity counts (`counts` in JSON, the header in Markdown and HTML) still describe the whole scan, and the Markdown says `Showing N of M findings`. `aegis report latest --min-severity high --limit 20` is the short read an agent wants after a scan.

| Exit | Meaning |
|------|---------|
| 0 | Rendered |
| 1 | No run matches, or the run has no readable `report.json` (runs catalogued before this change only have HTML, SARIF and `summary.json`) |
| 2 | Usage error (missing `<run>`, unknown flag, unsupported `--format`, unknown `--min-severity`, `--limit` not a positive integer) |

The old behaviour (convert `.aegis/audit.jsonl` `aegis/v1` events to SARIF, `--input`) is removed together with the `aegis/v1` event model.

## `aegis tools --help`

```
  Usage
    aegis tools <subcommand> [tool] [flags]

  Subcommands
    install [tool]  Install at the manifest pin; no tool = all tools
    status          Show state, version and path of each tool
    remove <tool>   Remove a provisioned binary

  Tools
    trivy | trufflehog | semgrep | zizmor

  Flags
    --tool=<name>   Same as giving the tool name
    --all           Every tool (the default for install)
    --ci            Fail if a tool does not resolve to its pinned version
    --help, -h      Show this help
```

`aegis tools` with no subcommand runs `status` and exits 0.

| Command | Notes |
|---------|--------|
| `aegis tools install` | No tool given: installs all four (Trivy, TruffleHog, Semgrep, zizmor). Same as `--all`. |
| `aegis tools install <name>` | One of `trivy`, `trufflehog`, `semgrep`, `zizmor` (also `--tool=<name>` / `--tool <name>`). Gitleaks and njsscan are not provisioned. |
| `aegis tools install --ci` | Fails (exit 1) if a tool does not resolve to its pinned version after install. Without `--ci` that is a warning. |
| `aegis tools status` | Table of state, version and path. States: `installed` (at the pin), `outdated` (a different version, or only an older copy that Aegis installed), `system` (found on `PATH`, not provisioned), `not_installed`. |
| `aegis tools remove <name>` | Removes a provisioned binary tree. Exit 2 if no tool is given. |

Install never uses Homebrew, on any platform. Trivy and TruffleHog come from the sha256-pinned release archives in `scanners-manifest.json`; Semgrep and zizmor from `pipx install --force <tool>==<pin>`, falling back to `uv tool install <tool>==<pin>`. Semgrep and zizmor need **pipx or uv** on `PATH`; Aegis points them at the tool root (`PIPX_HOME`, `PIPX_BIN_DIR`, `UV_TOOL_DIR`, `UV_TOOL_BIN_DIR` under `<tool root>/python/`), so nothing goes to `~/.local/bin`, and the install output names the installer it used. Once the pinned Trivy or TruffleHog is in place and works, the older copies that Aegis installed are removed; one that a running scan may be using stays until the next install. A Semgrep or zizmor already on `PATH` at the pinned version is used as is. When neither pipx nor uv is found the error says so and links to both. If a pinned download fails, the error says so and suggests an unpinned alternative for your OS (`brew install <tool>` on macOS, the project's release page elsewhere). Before installing, `aegis tools install` makes sure `AEGIS_HOME` is private (unless `AEGIS_TOOLS_DIR` is set): it creates a missing one at `0700`, and tightens an existing one that is empty, or holds only `bin` (a real directory you own) when neither the folder nor `bin` is group/other-writable, to `0700`, with a stderr notice. An `AEGIS_HOME` with any other entry that is not private is refused, with an error naming the folder, its mode and `chmod 700`; so is a symlinked one, which says to point `AEGIS_HOME` at the real directory (`AEGIS_HOME=$(realpath …)`) or replace the link. The install output ends with the tool root and the optional scanners (Gitleaks, njsscan) that `aegis tools` never installs, with whether each is on `PATH` and an install hint for your OS; `aegis tools status` lists them too. Exit codes: 0 all installed, 1 at least one failed, 2 usage error (unknown tool, subcommand or flag).

Auto-update of provisioned tools before a scan is **off** unless `AEGIS_TOOLS_AUTO_UPDATE=1` (exactly `1`).

## Environment variables

Set these in your shell. A `.env` file in the current directory is not read, because the current directory is often the repository being scanned.

| Variable | Effect |
|----------|--------|
| `AEGIS_HOME` | Catalog root and default tool root parent (default `~/.aegis`); must be private (`0700`) |
| `AEGIS_TOOLS_DIR` | Tool root for `aegis tools` (default `<AEGIS_HOME>/bin`): Trivy and TruffleHog archives, and Semgrep and zizmor installed by pipx or uv under `python/` |
| `AEGIS_TOOLS_AUTO_UPDATE` | Set to `1` to let a scan re-install a provisioned tool that is not at its pin. Any other value, or unset, means off |
| `AEGIS_BIN` | Used by `deploy/cron/aegis-scan.sh` (default: `bun $HOME/projects/aegis-security-agent/dist/cli/index.js`) and by the Claude Code plugin's `plugin/scripts/aegis` (first choice when set). A command line, split on spaces |
| `AEGIS_SOURCE` | Used only by the Claude Code plugin: a checkout of this repository, run as `bun $AEGIS_SOURCE/src/cli/index.ts` |
| `BUN_OPTIONS` | The plugin, cron and Hermes launchers add `--no-env-file --config=/dev/null`, so Bun takes no settings from the scanned directory. Add the same two flags when you run `bun src/cli/index.ts` yourself inside a repository you do not trust |
| `NO_COLOR` / `FORCE_COLOR` | Turn ANSI colour off / on (default: on only when stdout is a terminal) |
| `AEGIS_NOTIFY_CMD` | Used only by the cron wrapper. Command run after the batch, with the highest scan exit code and the target count |

## Planned commands (not implemented)

`explain <CWE|OWASP|rule>` and `rules update` are planned for 1.0 and are unknown commands today (exit 2).
