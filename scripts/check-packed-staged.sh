#!/usr/bin/env bash
set -euo pipefail
tmp="$(mktemp -d "${TMPDIR:-/tmp}/aegis-pack.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
npm pack --pack-destination "$tmp" --silent
packages=("$tmp"/*.tgz)
test "${#packages[@]}" -eq 1
prefix="$tmp/permanent Aegis's install"
mkdir -p "$prefix" "$tmp/repo"
npm --prefix "$prefix" install --ignore-scripts --no-audit --no-fund "${packages[0]}"
cli="$prefix/node_modules/.bin/aegis"
"$cli" --version
mkdir "$tmp/no-bun" "$tmp/other-os"
# npm's --os flag only affects optional dependencies, so tell npm itself it runs elsewhere.
echo 'Object.defineProperty(process, "platform", { value: "freebsd" });' > "$tmp/freebsd.cjs"
set +e
PATH="$tmp/no-bun" "$cli" --version 2> "$tmp/no-bun.log"
no_bun=$?
NODE_OPTIONS="--require=$tmp/freebsd.cjs" npm --prefix "$tmp/other-os" install --ignore-scripts --no-audit --no-fund "${packages[0]}" > "$tmp/other-os.log" 2>&1
other_os=$?
set -e
test "$no_bun" = 127
grep -q 'Aegis needs Bun .* or newer' "$tmp/no-bun.log"
test "$other_os" != 0
grep -q 'EBADPLATFORM' "$tmp/other-os.log"
echo "Packed install check: missing Bun is explained, unsupported system is refused."
cd "$tmp/repo"
# The developer's own git settings (a global core.hooksPath) must not decide the result.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
git init -q
git config user.name "Aegis fixture"
git config user.email "fixture@example.invalid"
"$cli" hook install --launcher "$cli"
test -x .git/hooks/pre-commit
cp .git/hooks/pre-commit "$tmp/original-hook"
if "$cli" hook install --launcher "$cli"; then
  echo "Installer accepted an existing hook" >&2
  exit 1
fi
cmp .git/hooks/pre-commit "$tmp/original-hook"
printf 'safe\n' > staged.txt
git add staged.txt
printf '%s\n' '-----BEGIN PRIVATE KEY-----' 'fake-fixture-only' '-----END PRIVATE KEY-----' > staged.txt
git_only="$(dirname "$(command -v git)")"
PATH="$git_only:/usr/bin:/bin" git commit -qm "safe staged commit"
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

git restore --staged unresolved.txt
printf '%s\n' '{"name":"aegis-fixture","private":true}' > package.json
git add package.json
"$cli" check --staged --json > "$tmp/builtin-only.json"
grep -q '"id":"npm-advisory","required":false,"status":"not-run"' "$tmp/builtin-only.json"
set +e
"$cli" check --staged --json --require-pack=npm-advisory > "$tmp/required-pack.json"
required_pack=$?
"$cli" check --staged --require-pack unknown-pack > "$tmp/unknown-pack.log" 2>&1
unknown_pack=$?
set -e
test "$required_pack" = 3
test "$unknown_pack" = 2
grep -q '"id":"npm-advisory","required":true,"status":"not-run"' "$tmp/required-pack.json"
echo "Packed staged check: unrun npm coverage is explicit and mandatory absence does not pass."
