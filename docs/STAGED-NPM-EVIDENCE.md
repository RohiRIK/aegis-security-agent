# Offline npm advisory evidence

The staged check reads Git objects, not the working tree. Its JSON records the
staged-diff digest, lockfile digests and selected engine. It still verifies that
the staged diff did not change during the check. The hook remains text-only
unless an operator integrates the explicit command in their own hook manager.

## Built-in engine

The cache directory is absolute and outside the checkout. It contains
`manifest.json` and `advisories.json`. The digest supplied via
`--npm-manifest-sha256` must come from an independently authenticated,
operator-owned source. A digest supplied by the repository or the cache
itself is not an authenticity check.

The manifest has schema `aegis/offline-npm-cache-v1`, payload size
`payloadBytes`, `payloadSha256`, and UTC epoch milliseconds
`preparedAtMs` / `expiresAtMs`. The maximum validity period is seven days.
The payload has schema `aegis/npm-advisories-v1` and an `entries` array of
records with `id`, npm `name`, inclusive `from`, optional exclusive `fixed`,
and `severity` (low, medium, high or critical). A missing `fixed` means the
interval is open-ended. Use one record per affected interval. This version
compares stable numeric versions only. Aegis verifies and consumes data; it
does not fetch, curate or publish an advisory feed. A passing verdict is
limited to the operator's supplied snapshot.

## Installed Trivy

Prepare the official Trivy database separately, outside any commit, using
your installed Trivy. Pass absolute paths to its executable and prepared
cache. Aegis rejects missing or expired database metadata. It passes only the
staged lockfile into a temporary directory with its own explicit scanner config,
ignores and environment. Aegis disables database updates, version checks and
telemetry, then verifies that Trivy reports the intended npm package inventory.
Use only an operator-trusted installation and cache. Trivy 0.70.0 is the first
tested adapter version; other versions that cannot provide the expected
evidence do not pass. At most four changed lockfiles are sent to Trivy per
check. The built-in path has no Trivy dependency.

Both adapters share the same required-dependency graph check. A missing locked
dependency, missing required peer, or orphaned nested entry is incomplete even
if the advisory engine can scan other entries. Uninstalled optional dependencies
are not required. This is a structural check of the supported lockfile
inventory, not an npm install or a validation of every dependency range.
Neither adapter claims a clean result for unsupported inputs. Neither route uses the other as
a silent fallback. See [CLI](./CLI.md#offline-npm-advisory-check) for selection.
