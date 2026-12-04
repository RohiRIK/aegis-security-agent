import { readFile } from "node:fs/promises";
import { join } from "node:path";

/**
 * Files that `aegis install` from 0.x wrote into a project and that 1.0 no
 * longer reads. `aegis scan` only points them out; it never edits or deletes
 * them (Aegis reports, it does not change the scanned tree).
 */
type LegacyCheck = { path: string; matches: (content: string) => boolean };

const LEGACY_CHECKS: LegacyCheck[] = [
  // 0.x policy file; 1.0 ignores it entirely.
  { path: "aegis-policy.json", matches: () => true },
  // OpenCode config loading the removed Aegis plugin: OpenCode fails to start it.
  { path: "opencode.json", matches: (c) => /aegis-security-agent|aegis/i.test(c) && /plugin/i.test(c) },
  // Claude hooks pointing at dist/hooks/*.js, which 1.0 no longer ships.
  { path: join(".claude", "hooks.json"), matches: (c) => /dist\/hooks\/(pre-tool-use|post-tool-use|stop)\.js/.test(c) },
];

const MAX_BYTES = 256 * 1024;

/** Relative paths of 0.x leftovers found in `dir`, in a fixed order. */
export async function findLegacyInstallFiles(dir: string): Promise<string[]> {
  const found: string[] = [];
  for (const check of LEGACY_CHECKS) {
    let content: string;
    try {
      const buf = await readFile(join(dir, check.path));
      content = buf.subarray(0, MAX_BYTES).toString("utf8");
    } catch {
      continue;
    }
    if (check.matches(content)) found.push(check.path.split("\\").join("/"));
  }
  return found;
}

export function legacyInstallNotice(files: string[]): string | null {
  if (files.length === 0) return null;
  return `Found files left by Aegis 0.x: ${files.join(", ")}. Aegis 1.0 does not use them and they are safe to remove (see "Upgrading from 0.x" in the README).`;
}
