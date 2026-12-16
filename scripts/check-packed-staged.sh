#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp -d "${TMPDIR:-/tmp}/aegis-pack.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
npm pack --pack-destination "$tmp" --silent
packages=("$tmp"/*.tgz)
test "${#packages[@]}" -eq 1
mkdir -p "$tmp/install" "$tmp/repo"
npm --prefix "$tmp/install" install --ignore-scripts --no-audit --no-fund "${packages[0]}"
cli="$tmp/install/node_modules/.bin/aegis"
"$cli" --version
cd "$tmp/repo"
git init -q
git config user.name "Aegis fixture"
git config user.email "fixture@example.invalid"
git config core.hooksPath "$tmp/repo/.git/hooks"
printf '#!/bin/sh\nexec "%s" check --staged\n' "$cli" > .git/hooks/pre-commit
chmod 700 .git/hooks/pre-commit
printf 'safe\n' > staged.txt
git add staged.txt
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'fake-fixture-only' '-----END PRIVATE KEY-----' > staged.txt
git commit -qm "safe staged commit"
git add staged.txt
printf 'safe in working tree only\n' > staged.txt
if git commit -qm "must be blocked"; then
  echo "Staged finding did not block commit" >&2
  exit 1
fi
test "$(git rev-list --count HEAD)" = 1
set +e
"$cli" check --staged --json > "$tmp/blocked.json"
blocked=$?
set -e
test "$blocked" = 1
grep -q '"status":"blocked"' "$tmp/blocked.json"
! grep -q 'fake-fixture-only' "$tmp/blocked.json"
git restore --staged staged.txt
ln -s staged.txt unresolved.txt
git add unresolved.txt
set +e
"$cli" check --staged --json > "$tmp/incomplete.json"
incomplete=$?
set -e
test "$incomplete" = 3
grep -q '"status":"incomplete"' "$tmp/incomplete.json"
test "$(git rev-list --count HEAD)" = 1
echo "Packed staged check: clean passed, staged finding blocked, incomplete reported."
