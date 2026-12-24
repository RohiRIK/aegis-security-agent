# Documentation index

Aegis is a scan-and-report orchestrator. A scan reports findings and never blocks; only the opt-in staged check can stop a commit. This index is for the current tree. Features marked planned in the README are not documented as if they already work.

## Current

- [../README.md](../README.md) — vision, install, what a scan does
- [CLI.md](CLI.md) — command reference, matching `aegis --help` today
- [SCHEMA.md](SCHEMA.md) — `aegis/v2` report and finding schema, de-duplication rules
- [SIEM.md](SIEM.md) — shipping `report.json`, SARIF or `summary.json`
- [TOOLS.md](TOOLS.md) — each scanner: behaviour, licence, network use, install; optional TruffleHog pre-commit snippet
- [ARCHITECTURE.md](ARCHITECTURE.md) — package layout, provisioner, catalog, release pipeline
- [CRON.md](CRON.md) — `deploy/cron/aegis-scan.sh` setup
- [SECURITY-HARDENING.md](SECURITY-HARDENING.md) — scan-path hardening (canonicalization, secret handling, untrusted repositories, catalog permissions)
- [examples/pre-commit-trufflehog.yaml](examples/pre-commit-trufflehog.yaml) — optional hook, pin 3.100.2, `--no-verification --no-update --trust-local-git-config`

## Claude Code plugin

- [../plugin/](../plugin/) — report-only plugin: `/aegis:scan`, `/aegis:report`, the `aegis:guide` skill and an optional background scan (see the README's "Claude Code plugin" section)
- [../plugin/skills/guide/SKILL.md](../plugin/skills/guide/SKILL.md) — how and when to use Aegis, written for an agent

## Agent and skill prompts

Shipped with the package (`package.json` `files`):

- [agents/aegis.md](agents/aegis.md) — report-only analyst prompt (interim; rewritten further in the knowledge / plugin slices)
- [agents/AGENTS-security-section.md](agents/AGENTS-security-section.md) — short drop-in security section
- [skills/AgentTrustBoundaries/](skills/AgentTrustBoundaries/) and [skills/SecretSafeHandling/](skills/SecretSafeHandling/)

The former CommandPathSafety skill lives at `skills/_advisory/command-path-safety/` in the repo root (advisory only, not an active skill) until the knowledge-skills slice folds it into CWE-78 / CWE-22 playbooks.

Stale research, design, SPEC/PLAN, OpenCode port/ADR, and similar documents were removed in the docs slice; they remain in git history.
