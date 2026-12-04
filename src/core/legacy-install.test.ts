import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { findLegacyInstallFiles, legacyInstallNotice } from "./legacy-install.ts";

let dir: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), "aegis-legacy-"));
});
afterEach(async () => {
  await rm(dir, { recursive: true, force: true });
});

describe("findLegacyInstallFiles", () => {
  test("finds nothing in a clean project", async () => {
    expect(await findLegacyInstallFiles(dir)).toEqual([]);
    expect(legacyInstallNotice([])).toBeNull();
  });

  test("finds the 0.x policy file, OpenCode plugin entry and Claude hooks", async () => {
    await writeFile(join(dir, "aegis-policy.json"), "{}");
    await writeFile(join(dir, "opencode.json"), JSON.stringify({ plugin: ["aegis-security-agent"] }));
    await mkdir(join(dir, ".claude"));
    await writeFile(
      join(dir, ".claude", "hooks.json"),
      JSON.stringify({ PreToolUse: [{ command: 'bun run "/opt/aegis/dist/hooks/pre-tool-use.js"' }] }),
    );
    const files = await findLegacyInstallFiles(dir);
    expect(files).toEqual(["aegis-policy.json", "opencode.json", ".claude/hooks.json"]);
    expect(legacyInstallNotice(files)).toContain("Upgrading from 0.x");
  });

  test("ignores unrelated opencode.json and hooks.json", async () => {
    await writeFile(join(dir, "opencode.json"), JSON.stringify({ plugin: ["some-other-plugin"] }));
    await mkdir(join(dir, ".claude"));
    await writeFile(join(dir, ".claude", "hooks.json"), JSON.stringify({ Stop: [{ command: "echo done" }] }));
    expect(await findLegacyInstallFiles(dir)).toEqual([]);
  });
});
