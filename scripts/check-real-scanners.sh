#!/usr/bin/env bash
# Runs the pinned scanners, not fakes, on a small repository written here, and
# fails when one of them does not run or misses the problem planted for it.
# Usage: bash scripts/check-real-scanners.sh [scanner...]   (default: all four)
# The scanners must be installed (`aegis tools install`); Semgrep needs semgrep.dev.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
tools=("$@")
[ "${#tools[@]}" -gt 0 ] || tools=(semgrep trivy trufflehog zizmor)
tmp="$(mktemp -d "${TMPDIR:-/tmp}/aegis-real.XXXXXX")"
trap 'rm -rf -- "$tmp"' EXIT
mkdir -p "$tmp/repo/.github/workflows"
cd "$tmp/repo"

printf 'const cp = require("child_process");\nmodule.exports = (req, res) => { eval(req.query.code); cp.exec("ls " + req.query.dir); res.end(); };\n' >app.js
printf 'FROM alpine:latest\nRUN sudo ls\n' >Dockerfile
printf 'on: issues\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo "${{ github.event.issue.title }}"\n' >.github/workflows/a.yml
# A random password for a host that does not exist, made at run time so that no
# credential-shaped text sits in this repository.
password="$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"
printf 'url = "https://user:%s@db.example.net/x"\n' "$password" >settings.txt

list="$(IFS=,; echo "${tools[*]}")"
# On a new machine Trivy first downloads its database, which can take over a minute.
bun "$root/src/cli/index.ts" scan . --no-catalog --json --strict-tools --timeout 300 --scanners "$list" >"$tmp/report.json"
python3 - "$tmp/report.json" "$password" "${tools[@]}" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
report, tools = json.loads(text), sys.argv[3:]
found = {tool: sorted({f["ruleId"] for f in report["findings"] if tool in (f["tool"], *f.get("tools", []))}) for tool in tools}
status = {t["name"]: t["status"] for t in report["tools"]}
for tool in tools:
    print(f"{tool}: {status.get(tool)}, {', '.join(found[tool]) or 'no findings'}")
if sys.argv[2] in text:
    sys.exit("The planted password is in the report")
bad = [t for t in tools if status.get(t) != "ok" or not found[t]]
if bad:
    sys.exit(f"Did not run or found nothing: {', '.join(bad)}")
PY
