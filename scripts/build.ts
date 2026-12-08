#!/usr/bin/env bun
/**
 * Bundles the CLI into dist/cli with the build commit embedded, so
 * `aegis --version` of an npm package says which commit it was built from.
 */
import { commitDefine } from "./build-commit.ts";

const result = Bun.spawnSync({
  cmd: ["bun", "build", "src/cli/index.ts", "--outdir", "dist/cli", "--target", "bun", "--format", "esm", ...(await commitDefine())],
  stdout: "inherit",
  stderr: "inherit",
});
process.exit(result.exitCode ?? 1);
