#!/bin/sh
':' //; exec bun --no-env-file --config=/dev/null "$0" "$@"
// The line above is shell and JavaScript at once: sh re-executes this file with
// Bun, and Bun sees a string and a comment. A plain `env bun` shebang would let
// the *current directory* configure Bun before Aegis runs: `bunfig.toml` can
// preload code and `.env` can redirect the scanners, and the current directory
// is usually the untrusted repository being scanned.
import { join } from "node:path";

await import(join(import.meta.dir, "..", "dist", "cli", "index.js"));
