# Documentation index

Aegis is a scan-and-report orchestrator. It reports findings and never blocks. This index is for the current tree (unpublished 0.3.0). Features marked planned in the README are not documented as if they already work.

## Current

- [../README.md](../README.md) — vision, install (from source today; npm after 1.0.0), what a scan does
- [CLI.md](CLI.md) — command reference, matching `aegis --help` today
- [TOOLS.md](TOOLS.md) — each scanner: behaviour, licence, network use, install; optional TruffleHog pre-commit snippet
- [ARCHITECTURE.md](ARCHITECTURE.md) — package layout, provisioner, catalog, release pipeline
- [CRON.md](CRON.md) — `deploy/cron/aegis-scan.sh` setup
- [SECURITY-HARDENING.md](SECURITY-HARDENING.md) — scan-path hardening (canonicalization, secret handling, cache and catalog permissions)
- [examples/pre-commit-trufflehog.yaml](examples/pre-commit-trufflehog.yaml) — optional hook, pin 3.95.2, `--no-verification --no-update`

## Agent and skill prompts

Shipped with the package (`package.json` `files`):

- [agents/aegis.md](agents/aegis.md) — report-only analyst prompt (interim; rewritten further in the knowledge / plugin slices)
- [agents/AGENTS-security-section.md](agents/AGENTS-security-section.md) — short drop-in security section
- [skills/AgentTrustBoundaries/](skills/AgentTrustBoundaries/) and [skills/SecretSafeHandling/](skills/SecretSafeHandling/)

The former CommandPathSafety skill lives at `skills/_advisory/command-path-safety/` in the repo root (advisory only, not an active skill) until the knowledge-skills slice folds it into CWE-78 / CWE-22 playbooks.

## Legacy

- [SIEM.md](SIEM.md) — `aegis/v1` NDJSON audit log and the `aegis report` converter. `aegis scan` does not write this log. Current machine-readable output is the catalog SARIF, `summary.json`, and `aegis scan --json`.

Stale research, design, SPEC/PLAN, OpenCode port/ADR, and similar documents were removed in this slice; they remain in git history.
