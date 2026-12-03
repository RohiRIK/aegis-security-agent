#!/usr/bin/env bash
# Fail when src/cli/** changes without a README.md, docs/, or CHANGELOG.md change.
# Skip is handled in the workflow via the docs-skip PR label, not here.
set -euo pipefail

BASE="${DOCS_SYNC_BASE:-}"
HEAD="${DOCS_SYNC_HEAD:-HEAD}"

if [[ -z "$BASE" ]]; then
  echo "DOCS_SYNC_BASE is not set" >&2
  exit 2
fi

if [[ "$BASE" =~ ^0+$ ]]; then
  echo "No previous commit to compare (DOCS_SYNC_BASE is all zeros); skipping."
  exit 0
fi

if ! git cat-file -e "${BASE}^{commit}" 2>/dev/null; then
  echo "Cannot resolve base commit ${BASE}; fetching..."
  git fetch --no-tags origin "$BASE" 2>/dev/null || git fetch --no-tags origin
fi

changed="$(git diff --name-only "${BASE}...${HEAD}")"
if [[ -z "$changed" ]]; then
  echo "No file changes between ${BASE} and ${HEAD}."
  exit 0
fi

cli_changed="$(printf '%s\n' "$changed" | grep -E '^src/cli/' || true)"
if [[ -z "$cli_changed" ]]; then
  echo "No src/cli/** changes; docs-sync OK."
  exit 0
fi

docs_changed="$(printf '%s\n' "$changed" | grep -E '^(README\.md|CHANGELOG\.md|docs/)' || true)"
if [[ -n "$docs_changed" ]]; then
  echo "src/cli/** changed, and docs or changelog also changed:"
  printf '%s\n' "$docs_changed" | sed 's/^/  /'
  exit 0
fi

echo "src/cli/** changed without a README.md, docs/, or CHANGELOG.md change:"
printf '%s\n' "$cli_changed" | sed 's/^/  /'
echo
echo "Update docs in this PR, or add the docs-skip label if the CLI change has no user-facing doc impact."
exit 1
