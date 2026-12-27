#!/bin/sh
':' /*
# This file is shell and JavaScript at once: sh runs this part and re-executes the
# file with Bun, and Bun sees a string and a comment. A plain `env bun` shebang
# would let the *current directory* configure Bun before Aegis runs: `bunfig.toml`
# can preload code and `.env` can redirect the scanners, and the current directory
# is usually the untrusted repository being scanned.
#
# The version is checked here because Bun 1.0 answers these flags with its own help
# text and 1.1 to 1.3.0 load `.env` anyway. Shell builtins only: PATH may be bare.
need=1.4.5 # engines.bun in package.json

number() { # 1.4.5 -> 1004005, anything else -> 0
  case $1 in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) echo 0; return ;;
  esac
  rest=${1#*.}
  patch=${rest#*.}
  echo $((${1%%.*} * 1000000 + ${rest%%.*} * 1000 + ${patch%%[!0-9]*}))
}

if ! bun=$(command -v bun); then
  echo "Aegis needs Bun $need or newer, and Bun was not found on PATH." >&2
  echo "Install it from https://bun.sh or with: npm install -g bun" >&2
  exit 127
fi
have=$(bun --version 2>/dev/null)
if [ "$(number "$have")" -lt "$(number "$need")" ]; then
  echo "Aegis needs Bun $need or newer, and $bun is ${have:-not working}." >&2
  echo "Update it the way you installed it, for example: bun upgrade. See https://bun.sh" >&2
  exit 127
fi
exec bun --no-env-file --config=/dev/null "$0" "$@"
*/
import { join } from "node:path";

await import(join(import.meta.dir, "..", "dist", "cli", "index.js"));
