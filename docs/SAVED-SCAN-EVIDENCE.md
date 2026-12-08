# Saved scan evidence

```sh
aegis history [<catalog-repo>]
aegis compare
aegis compare <repo/date/run> <repo/date/run> [<repo/date/run> ...]
```

`history` lists local run references only. It does not read finding details or upload anything. An interactive `compare` asks for a repo and the number of saved runs to compare (default and minimum: two), then asks you to select them. Scripts pass explicit distinct run references; `compare` does not run any scanners. Selected scans are ordered by verified start timestamps when available. If a timestamp cannot be verified, the catalog order is displayed and unverifiable transitions remain inconclusive. No scan is skipped merely to make a pair comparable.

A new catalog run is written to a private staging directory and published together with owner-only metadata recording SHA-256 of the exact `report.json` bytes, bound to the full run reference. Existing legacy runs remain viewable with an **Unverified** warning. Changed catalog reports are not rendered or used as evidence. External reports can be explicitly rendered but are not admitted to the comparison catalog. The digest detects changes relative to the stored metadata; a writer who can change both files is not authenticated by it. Even a matching checksum does not make strings trusted instructions. The checksum covers canonical JSON, not pre-rendered copies opened outside Aegis.

## What else changed between two runs

After each transition's npm verdict, `compare` prints three more facts for verified runs (counts and tool names only, never paths or finding text):

- **Findings:** how many are new, gone and unchanged (matched by fingerprint), with the unchanged ones counted per tool, e.g. `2 new, 0 gone, 5 unchanged (zizmor 5)`.
- **Scanner set:** when the runs examined input with different tools (`coverage.toolsRun` plus `coverage.toolsNothingToScan`), the added and removed tools, how many new findings come only from added scanners (more coverage, not new issues in the code), and how many gone findings come only from scanners the later run did not run (less coverage, not fixes).
- **Target configuration:** when one run honoured the target's `aegis-rules.json` / `.aegisignore` / `.gitignore` and the other did not (`coverage.targetConfig`).

None of these lines is fix evidence; only the npm pilot below can report **Fix evidence found**.

## Narrow npm pilot

**Fix evidence found** requires clean full scans from the same local checkout, a fresh Trivy result naming the root `package-lock.json`, and independently captured lockfile bytes matching their tracked Git blobs before and after each scan. The optional `npmEvidence` object records the revision, lockfile SHA-256 and normalized names and versions; it does not preserve source snippets, package URLs, or raw scanner output. As with the rest of a full report, keep this data private. The index does not show it.

The first implementation accepts only v3 npm lockfiles with supported stable versions and no linked packages or aliases, and only exact fixed versions reported by Trivy. All later copies must match that version; removed packages, unsupported criteria or absent coverage are **Inconclusive**. A matching advisory in the later run is **Still present**. A verified fix that is subsequently reported again is marked as a recurrence. The local scanner-output cache is bypassed for scans that can collect this evidence. Other package managers, cross-checkout comparisons, broad version-range inference, and authenticated cross-host imports are not supported. No result proves that a fix reached production.

## Review, explain, and draft

```sh
aegis review provenance <repo/date/run>
aegis review triage <repo/date/run>
aegis review note <repo/date/run> <finding-number>
```

- **Provenance** separates the scanned Git revision, coverage, recorded scanner version and status, and the native report schema when recorded. Ruleset and advisory DB revisions are `unknown` when the result does not identify the actual inputs used. A schema version is not a database version. A scanner version is a recorded observation, not a binary attestation.
- **Triage** lists the highest severity first, then by confidence (`high`, `medium`, `low`; see [SCHEMA.md](SCHEMA.md#findings)), then corroborated findings before scanner-only reports, without changing scanner severity. Each entry names the `ruleId`, the tool, the `location` (`file:line`), CWE ids when known, and a specific `reason` (for example the likely-false-positive reason, the test path that capped the severity, or the scanner's own summary). It also reports local relevance, a suggested next action, and a verification step. Repetition across scanners is not independent evidence and does not raise confidence. The `ordinal` is the finding's original one-based position and selects it for the next command.
- **Note** writes a Markdown draft to stdout with the rule, severity, CWE (when known), location, confidence and an evidence summary. Only validated fields reach it: the rule id, path and package must match strict character sets or they are withheld, CWE ids must be `CWE-<n>`, and the scanner's summary is reduced to plain words with links removed and token-like strings (20+ key-like characters, or 12+ mixed letters and digits) and quoted literals of 4+ characters shown as `[redacted]`. For secret-type findings (CWE-798 or CWE-259, or from TruffleHog, Gitleaks, gitleaks-replacement or custom-patterns), for Semgrep and njsscan, and for Trivy misconfiguration findings, the rule id is used instead of the scanner's message, because those messages can quote a short secret. No code snippet or matched value is included, and nothing is posted. Review it privately before sharing.
- **Optional explanation**: an existing assistant can summarize the structured `provenance` or `triage` result, citing its run reference and finding ordinal. Pass only this limited output, never raw findings or scanner logs. The assistant should explain the recorded evidence and gaps, not change the comparison outcome or run follow-up actions on its own. No model is invoked or required by Aegis.
