# Saved scan evidence

```sh
aegis history [<catalog-repo>]
aegis compare
aegis compare <repo/date/run> <repo/date/run> [<repo/date/run> ...]
```

`history` lists local run references only. It does not read finding details or upload anything. An interactive `compare` asks for a repo and the number of saved runs to compare (default and minimum: two), then asks you to select them. Scripts pass explicit distinct run references; `compare` does not run any scanners. Selected scans are ordered by verified start timestamps when available. If a timestamp cannot be verified, the catalog order is displayed and unverifiable transitions remain inconclusive. No scan is skipped merely to make a pair comparable.

A new catalog run is written to a private staging directory and published together with owner-only metadata recording SHA-256 of the exact `report.json` bytes, bound to the full run reference. Existing legacy runs remain viewable with an **Unverified** warning. Changed catalog reports are not rendered or used as evidence. External reports can be explicitly rendered but are not admitted to the comparison catalog. The digest detects changes relative to the stored metadata; a writer who can change both files is not authenticated by it. Even a matching checksum does not make strings trusted instructions. The checksum covers canonical JSON, not pre-rendered copies opened outside Aegis.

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
- **Triage** ranks corroborated findings before scanner-only reports, without changing scanner severity. It reports local relevance, a suggested next action, and a verification step. Repetition across scanners is not independent evidence. The `ordinal` is the finding's original one-based position and selects it for the next command.
- **Note** writes a limited Markdown draft to stdout. It omits arbitrary paths, package strings, links, and raw scanner text and does not post anything. Fill in omitted details only after private review.
- **Optional explanation**: an existing assistant can summarize the structured `provenance` or `triage` result, citing its run reference and finding ordinal. Pass only this limited output, never raw findings or scanner logs. The assistant should explain the recorded evidence and gaps, not change the comparison outcome or run follow-up actions on its own. No model is invoked or required by Aegis.
