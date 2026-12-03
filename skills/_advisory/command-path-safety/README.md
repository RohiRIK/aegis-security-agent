---
status: advisory
holding: true
---

# Command & path safety (advisory)

> **Advisory reference, not an active skill.** This content was moved out of
> `docs/skills/CommandPathSafety/` when Aegis dropped command gating and became a
> scan-and-report tool. Nothing here blocks, denies or gates a command: it is
> hardening guidance only. It is parked here so the knowledge-skills slice can fold
> it into the CWE-78 (OS command injection) and CWE-22 (path traversal) playbooks.

## Overview

Treat commands and paths as structured, validated inputs.

## Workflow Routing

| Workflow | Trigger | File |
|---------|---------|------|
| **HardenCommandExecution** | "command injection", "shell safety", "exec hardening", "safe subprocess" | `Workflows/HardenCommandExecution.md` |
| **EnforcePathBoundaries** | "path traversal", "zip slip", "installer safety", "path boundaries" | `Workflows/EnforcePathBoundaries.md` |

## SkillSearch

- Command injection guidance: `SkillSearch('command path safety command injection patterns')` → loads `CommandInjectionPatterns.md`
- Path and installer guidance: `SkillSearch('command path safety path traversal installer safety')` → loads `PathTraversalAndInstallerSafety.md`

## Use This Skill To

- Replace shell interpolation with validated structured execution.
- Enforce path roots for writes, extraction, and installer operations.
- Review archive and installer behavior for traversal and boundary escapes.

## Not This Skill

- Not for exploit scanning or malware analysis.
- Use an Aegis scan report for repo-wide findings and exploitability review.
