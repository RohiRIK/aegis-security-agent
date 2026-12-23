#!/usr/bin/env bash
# Async Stop hook: when the user turned on "Background scan after each turn"
# (userConfig scan_on_stop) and the project changed since the last scan, run
# `aegis scan --diff --summary` and hand Claude a one-paragraph summary on its next
# turn. It runs with "async": true, so it cannot block or delay anything, and it
# always exits 0: a missing CLI, a failed scan or a finding is never an error here.
# `--diff` keeps it cheap: only files changed versus the default branch (plus
# uncommitted and untracked ones) are scanned, and Trivy runs only when a
# lockfile or manifest changed. Outside git Aegis falls back to a full scan.
set -u

cat >/dev/null # hook input on stdin is not needed

case "${CLAUDE_PLUGIN_OPTION_SCAN_ON_STOP:-false}" in
  true|1|yes|on) ;;
  *) exit 0 ;;
esac

project="${CLAUDE_PROJECT_DIR:-$PWD}"
[ -d "$project" ] || exit 0
data="${CLAUDE_PLUGIN_DATA:-${TMPDIR:-/tmp}/aegis-plugin}"
mkdir -p "$data" 2>/dev/null || exit 0
key="$(printf '%s' "$project" | cksum | cut -d' ' -f1)"
state="$data/last-scan-$key"
lock="$data/scan-$key.lock"

# Fingerprint of the working tree: HEAD plus `git status`. Outside git, fall
# back to at most one scan every 10 minutes.
if fp="$(git -C "$project" rev-parse HEAD 2>/dev/null; git -C "$project" status --porcelain 2>/dev/null)" && [ -n "$fp" ]; then
  fp="$(printf '%s' "$fp" | cksum | cut -d' ' -f1)"
else
  fp="nogit-$(( $(date +%s) / 600 ))"
fi
[ -f "$state" ] && [ "$(cat "$state" 2>/dev/null)" = "$fp" ] && exit 0

# One scan per project at a time; a stale lock (over 1 hour) is taken over.
if ! mkdir "$lock" 2>/dev/null; then
  if [ -n "$(find "$lock" -maxdepth 0 -mmin +60 2>/dev/null)" ]; then
    rm -rf "$lock"; mkdir "$lock" 2>/dev/null || exit 0
  else
    exit 0
  fi
fi
trap 'rm -rf "$lock"' EXIT

summary="$("${CLAUDE_PLUGIN_ROOT:-$(dirname "$0")/..}/scripts/aegis" scan "$project" --diff --summary 2>/dev/null)" || exit 0
printf '%s' "$fp" >"$state"

# Turn the summary into the hook's JSON reply. Bun or Node, whichever exists.
js='
let s = "";
process.stdin.on("data", (d) => (s += d)).on("end", () => {
  let x;
  try { x = JSON.parse(s); } catch { return; }
  const f = x.findings || {};
  const worst = (f.critical || 0) + (f.high || 0);
  const cov = x.coverage || {};
  const scope = cov.mode === "diff"
    ? `changes vs ${cov.baseRef} (${cov.changedFiles || 0} files)`
    : "whole tree";
  const parts = [
    `Aegis background scan of ${x.repo} (${x.commit}, ${scope}), report only: ${x.total} findings ` +
      `(critical ${f.critical || 0}, high ${f.high || 0}, medium ${f.medium || 0}, low ${f.low || 0}, info ${f.info || 0}).`,
  ];
  if ((x.degraded || []).length) parts.push(`Timed out or crashed: ${x.degraded.join(", ")}.`);
  if ((x.skipped || []).length) parts.push(`Not installed: ${x.skipped.join(", ")}.`);
  if (x.notice) parts.push(x.notice);
  if (x.catalogPath) parts.push(`Report: ${x.catalogPath}.`);
  if (worst > 0) parts.push("To read the worst ones: aegis report latest --min-severity high --limit 20. Mention them to the user; do not treat them as a blocker.");
  process.stdout.write(JSON.stringify({ systemMessage: parts.join(" ") }) + "\n");
});'
if command -v bun >/dev/null 2>&1; then
  printf '%s' "$summary" | bun --no-env-file --config=/dev/null -e "$js" 2>/dev/null
elif command -v node >/dev/null 2>&1; then
  printf '%s' "$summary" | node -e "$js" 2>/dev/null
fi
exit 0
