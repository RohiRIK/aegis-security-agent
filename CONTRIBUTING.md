# Contributing to Aegis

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

## Releases and npm publish

Versioning and GitHub releases are driven by [release-please](https://github.com/googleapis/release-please), configured in `release-please-config.json` and `.release-please-manifest.json`. There is one npm publish path: the Release Please workflow, and only when a release is actually created. Do not add a second tag-triggered publish workflow.
