#!/usr/bin/env bun

import { mkdir } from "node:fs/promises";
import { commitDefine } from "./build-commit.ts";

const define = await commitDefine();

const targets = [
  {
    target: "bun-darwin-arm64",
    output: "binaries/aegis-darwin-arm64",
  },
  {
    target: "bun-darwin-x64",
    output: "binaries/aegis-darwin-x64",
  },
  {
    target: "bun-linux-x64",
    output: "binaries/aegis-linux-x64",
  },
  {
    target: "bun-linux-arm64",
    output: "binaries/aegis-linux-arm64",
  },
] as const;

await mkdir("binaries", { recursive: true });

for (const { target, output } of targets) {
  console.log(`Building ${target}...`);
  const result = Bun.spawnSync({
    cmd: [
      "bun",
      "build",
      "--compile",
      // The current directory is often the untrusted repo being scanned.
      "--no-compile-autoload-dotenv",
      "--no-compile-autoload-bunfig",
      "--target",
      target,
      "src/cli/index.ts",
      "--outfile",
      output,
      ...define,
    ],
    stdout: "inherit",
    stderr: "inherit",
  });

  if (result.exitCode !== 0) {
    process.exit(result.exitCode);
  }
}
