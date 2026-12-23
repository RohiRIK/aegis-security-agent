#!/usr/bin/env bun

/**
 * Version Sync Verification
 *
 * Ensures all files that reference the aegis-security-agent version
 * match the canonical version in package.json.
 *
 * Usage: bun run scripts/verify-version-sync.ts
 *
 * Source of truth: package.json → version field
 *
 * Checked locations:
 *   - hermes-plugin/plugin.yaml → "version: X.Y.Z" (Hermes plugin manifest)
 *   - CHANGELOG.md              → newest released section, "## [X.Y.Z](…)"
 *
 * A file or line that cannot be found is a failure: a check that silently
 * skips would report versions as in sync without having compared them.
 */

import { resolve, join } from "node:path";

const ROOT = resolve(import.meta.dir, "..");

interface VersionCheck {
  file: string;
  description: string;
  extract: (content: string) => string | null;
}

const checks: VersionCheck[] = [
  {
    file: "hermes-plugin/plugin.yaml",
    description: "Hermes plugin manifest version",
    extract: (content) => {
      const match = content.match(/^version: (\d+\.\d+\.\d+)/m);
      return match?.[1] ?? null;
    },
  },
  {
    file: "CHANGELOG.md",
    description: "newest released section",
    extract: (content) => {
      const match = content.match(/^## \[(\d+\.\d+\.\d+)\]\(/m);
      return match?.[1] ?? null;
    },
  },
];

async function main(): Promise<void> {
  const pkgPath = join(ROOT, "package.json");
  const pkg = (await Bun.file(pkgPath).json()) as { version: string };
  const expected = pkg.version;

  console.log(`\n  Source of truth: package.json → ${expected}\n`);

  let failures = 0;

  for (const check of checks) {
    const filePath = join(ROOT, check.file);
    const file = Bun.file(filePath);

    if (!(await file.exists())) {
      console.log(`  ✗  FAIL  ${check.file} (file not found)`);
      failures++;
      continue;
    }

    const content = await file.text();
    const found = check.extract(content);

    if (found === null) {
      console.log(`  ✗  FAIL  ${check.file} — ${check.description} (pattern not found)`);
      failures++;
      continue;
    }

    if (found === expected) {
      console.log(`  ✓  OK    ${check.file} → ${found}`);
    } else {
      console.log(`  ✗  FAIL  ${check.file} → ${found} (expected ${expected}) — ${check.description}`);
      failures++;
    }
  }

  console.log();

  if (failures > 0) {
    console.log(`  ${failures} version mismatch(es) found. Update files to match package.json v${expected}.\n`);
    process.exit(1);
  }

  console.log(`  All versions in sync.\n`);
}

await main();
