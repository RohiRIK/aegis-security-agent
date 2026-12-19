#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
repo=RohiRIK/aegis-security-agent
skill=clawhub/aegis-security-agent
version=$(node -p 'require("./package.json").version')
tag="aegis-security-agent-v$version"
commit=$(git rev-parse HEAD)
args=()
case ${1:-} in
  --dry-run) args+=(--dry-run) ;;
  --publish)
    test -z "$(git status --porcelain)" || { echo 'Use a clean checkout' >&2; exit 1; }
    test "$(gh release view "$tag" -R "$repo" --json isDraft,isPrerelease --jq '.isDraft or .isPrerelease')" = false
    test "$(gh api "repos/$repo/commits/$tag" --jq .sha)" = "$commit"
    test "$(git ls-files -- "$skill")" = "$skill/SKILL.md"
    ;;
  *) echo 'Specify --dry-run or --publish' >&2; exit 2 ;;
esac
# Only transport the tracked skill from the specified revision, never local extras.
stage=$(mktemp -d)
git archive "$commit" "$skill/SKILL.md" | tar -x -C "$stage"
clawhub skill publish "$stage/$skill" --slug aegis-security-agent --name 'Aegis Security Agent' \
  --version "$version" --changelog "Review saved Aegis $version reports separately from staged Shield checks." \
  --source-repo "$repo" --source-ref "refs/tags/$tag" --source-commit "$commit" --source-path "$skill" --json "${args[@]}"
