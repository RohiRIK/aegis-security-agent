# Contributing to Aegis

## Branches

Create your branch from `dev` and open pull requests against `dev`. At release time `dev` is promoted to `main` through a reviewed `dev` → `main` pull request (see Releases and npm publish).

## Development setup

Aegis is a Bun project. CI and the release workflow use **Bun 1.4.5**. Local development should use Bun 1.4.5 or newer (`engines.bun` in `package.json`).

```bash
bun install --frozen-lockfile
bunx tsc --noEmit
bun test
bun run build
```

Tests run with a temporary `HOME` and without your `AEGIS_*` variables (`tests/preload.ts`). `scripts/check-real-scanners.sh` runs the installed scanners on a small sample; CI runs it with the pinned versions.

`dist/` is build output and is not committed. `bin/aegis.ts` loads `dist/cli/index.js`, so run `bun run build` before exercising the CLI or the `aegis` bin.

`tasks/` is local scratch and is gitignored.

## Testing Aegis on other projects

To improve Aegis we scan other projects with it and use what we learn to fix bugs and false positives. Their results never go into this repository: do not commit reports (HTML, Markdown, SARIF, JSON, `summary.json`), findings, counts, file paths or code from a scanned project. Keep scan output outside the repo (the `~/.aegis` catalog or a temp directory). Commit messages, PR descriptions and test fixtures describe only the change to Aegis, and fixtures are written from scratch with generic names.

## Docs stay in sync

Every pull request that changes user-facing behaviour must update the relevant docs and `CHANGELOG.md` in the same PR. Reviewers treat doc accuracy as part of a CLEAR review: do not describe removed features as current, and do not describe planned 1.0 work (`aegis explain`, `aegis rules update`) as if it already ships.

In particular, a change under `src/cli/**` must also touch at least one of `README.md`, `docs/`, or `CHANGELOG.md`. CI job `docs-sync` enforces that, using a merge-base diff against the PR base (or the previous commit on a push to `main`). To skip the job for a mechanical CLI change that truly has no doc impact, add the `docs-skip` label to the pull request. Do not use that label to land a user-visible CLI change without docs.

The job runs with the workflow's read-only `contents: read` permissions and does not use `pull_request_target`.

When you add or change commands or flags, update [docs/CLI.md](docs/CLI.md) so it still matches `aegis --help` / `aegis scan --help` (and document flags that work but are missing from help, as today's `--scanners` family does).

## Releases and npm publish

Update package.json, hermes-plugin/plugin.yaml and CHANGELOG.md together through dev and main. After CI passes, run **Actions → Release (one click)** on main. No GitHub App is needed.

The workflow first checks the CI, docs-sync and CodeQL runs for the push of that exact commit to main. If a job failed, was cancelled or skipped, is missing or is still running, it stops before creating a release and names the job. Rerun that job or wait for it, then start the release again: the latest attempt counts. When you add, rename or remove a CI job, update the list in `scripts/check-ci-passed.ts`; a test fails until they match. To check a commit yourself, run `bun scripts/check-ci-passed.ts RohiRIK/aegis-security-agent <full commit SHA>` with the GitHub CLI signed in.

After that it creates `aegis-security-agent-vX.Y.Z` at the tested commit and publishes the packed CLI using the repository `NPM_TOKEN`. Retry failed jobs on the same commit; never move tags. Check npm latest and the installed CLI version.

From a clean checkout of the released commit with GitHub and ClawHub CLIs authenticated, run `bash scripts/publish-clawhub.sh --dry-run`, then `bash scripts/publish-clawhub.sh --publish`. The helper uses local authentication, not a stored CI token. Check `clawhub inspect aegis-security-agent` after moderation. Submit the Hermes catalog pin separately against the released commit.

