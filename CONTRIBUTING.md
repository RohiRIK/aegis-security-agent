# Contributing to Aegis

## Branches

Create your branch from `dev` and open pull requests against `dev`. At release time `dev` is promoted to `main` through a reviewed `dev` → `main` pull request; apart from those, `main` only receives Release Please's Release PRs (see Releases and npm publish).

## Development setup

Aegis is a Bun project. CI and the release workflow use **Bun 1.4.5**. Local development should use Bun 1.4.5 or newer (`engines.bun` in `package.json`).

```bash
bun install --frozen-lockfile
bunx tsc --noEmit
bun test
bun run build
```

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

Versioning and GitHub releases are driven by [release-please](https://github.com/googleapis/release-please), configured in `release-please-config.json` and `.release-please-manifest.json`. There is one npm publish path: the Release Please workflow, and only when a release is actually created. Do not add a second tag-triggered publish workflow.

### Release App credentials

The Release Please workflow opens Release PRs and tags with a token from the `rohirik-release` GitHub App instead of the default `GITHUB_TOKEN`, because PRs and tags created with `GITHUB_TOKEN` do not trigger other workflows (the required `test` and `docs-sync` checks would never run on a Release PR). The repository needs:

- Actions variable `RELEASE_APP_CLIENT_ID`: the App's Client ID.
- Actions secret `RELEASE_APP_PRIVATE_KEY`: a private key generated for that App.

If either is missing the workflow fails at its first step with a message that names what is missing. It does not fall back to `GITHUB_TOKEN`. The App has Contents and Pull requests read and write permissions only and is installed only on the repositories that release this way. To rotate, generate a new key in the App's settings, update the secret, then delete the old key.

