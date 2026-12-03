# Documentation Index

This directory contains documentation for the Aegis Security Agent.

## Active Documentation

- [CRON.md](CRON.md) - Cron setup guide (OS cron, not Hermes cron)
- [SECURITY-HARDENING.md](SECURITY-HARDENING.md) - Threat model + hardening controls for the scan path (partly historical)
- [agents/aegis.md](agents/aegis.md) - Report-only analyst agent prompt (interim)

## Archival / Superseded Documentation

Aegis is now a scan-and-report tool: it never blocks, gates or approves. The documents below describe features that were removed (OpenCode plugin, Claude hooks, sandbox/Docker, HITL, `aegis install`, `aegis verdict`, verdicts, `aegis-policy.json`). Each carries a banner. They are kept for reference until the docs rewrite and are not instructions:

- [ARCHITECTURE.md](ARCHITECTURE.md) - Old system architecture
- [SIEM.md](SIEM.md) - SIEM guide for the old audit log
- [AEGIS.md](AEGIS.md) - Old analyst-agent overview
- [MEGA-EXPANSION.md](MEGA-EXPANSION.md) - Multi-language built-in scanners technical summary
- [FINAL-VERIFICATION.md](FINAL-VERIFICATION.md) - P3 integration verification report

- [AUDIT-claude-opus.md](AUDIT-claude-opus.md) - Architecture audit (July 2026)
- [RECON-dual-purpose.md](RECON-dual-purpose.md) - Reconnaissance summary
- [PLAN.md](PLAN.md) - Early project plan (superseded by dual-purpose pivot)
- [OPENCODE-PORT.md](OPENCODE-PORT.md) - Notes on porting to OpenCode (superseded)
- [ADR-opencode-port.md](ADR-opencode-port.md) - Architecture Decision Record: OpenCode port (superseded)
- [arch-review.md](arch-review.md) - Architecture review notes (superseded)
- [summary-letter.md](summary-letter.md) - Summary letter (superseded)

## Research and Design

- [design/](design/) - Design mockups and diagrams
- [research/](research/) - Research notes
- [source-research/](source-research/) - Raw source material and references
- [skills/](skills/) - Security guidance skills (AgentTrustBoundaries, SecretSafeHandling)
- [agents/](agents/) - Agent configurations for AI integration

## Other Documentation

- [qa-report.md](qa-report.md) - Quality assurance report
- [SPEC.md](SPEC.md) - Detailed specification (may be superseded in parts)

## Moved

- `skills/_advisory/command-path-safety/` (repo root) - the former CommandPathSafety skill, parked as advisory reference until it is folded into the CWE-78 / CWE-22 playbooks.
