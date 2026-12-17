# Aegis Shield: engineering graph

**Goal:** developers know whether to proceed, fix a serious finding or obtain
more evidence, before the change enters a repository.

~~~mermaid
flowchart LR
    A[Read the Git index] --> B[Built-in staged verdict]
    B --> C[Opt-in pre-commit hook]
    B --> D[Scanner pack contract and pinned cache]
    D --> N[Offline npm: built-in or installed Trivy]
    N --> E[More language and infrastructure packs]
    A --> F[Reviewed dependency patch and rescan]
    D --> F
    B --> G[Packaged Git smoke: Linux and macOS]
    C --> H[Local shield workflow]
    E --> H
    F --> H
    G --> H
    H --> I[Skills, CI and redacted demo]
~~~

| Node | Exit gate |
| --- | --- |
| A–B | A partial stage is read from Git, not disk. A clean stage passes, high/critical findings block, and incomplete required coverage never passes. No patch or network action. |
| C | Installs only when requested, preserves existing hooks, and never downloads in a commit. |
| D–E | Start with npm. Add language and infrastructure packs by demand (for example Python, Rust, PowerShell, Shell, Go, Actions, Docker and IaC). Each pack records precisely what it checked, which version ran, and what was skipped. |
| F | Show the minimal dependency diff; alter files only after explicit approval. Recheck that the source state still matches, then rescan equivalent scope. Missing evidence is inconclusive. No automatic stage, commit or push. |
| G | Pack/install the CLI artifact on Linux and macOS, then exercise it through actual Git commits with synthetic input. Measure repeat-run performance on a known small diff; target ≤5 seconds after preparation. |
| H–I | Same local CLI and verdict for humans and skills. Optional CI integration and an install-free synthetic demo. Only a redacted receipt is intended for sharing. |

The npm slice supports two opt-in engines: a built-in matcher with authenticated
prepared data, and installed Trivy with a prepared database. It does not
provision data, change the default hook, or apply a fix. Next is node F,
followed by broader pack coverage. Keep TypeScript/Bun until measurements
identify a packaging or runtime bottleneck.
