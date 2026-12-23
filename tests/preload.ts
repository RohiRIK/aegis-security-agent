import { afterAll, mock } from "bun:test";
import { mkdtempSync, rmSync } from "node:fs";
import * as os from "node:os";
import { join } from "node:path";

// Tests must not depend on, or write to, the developer's own Aegis setup.
// Bun's `homedir()` does not follow a later change to HOME, so both are set.
const home = mkdtempSync(join(os.tmpdir(), "aegis-test-home-"));
process.env.HOME = home;
// A global core.hooksPath or filter on the developer's machine changes what git does.
process.env.GIT_CONFIG_GLOBAL = "/dev/null";
process.env.GIT_CONFIG_NOSYSTEM = "1";
const patched = { ...os, homedir: () => home };
mock.module("node:os", () => ({ ...patched, default: patched }));
for (const name of Object.keys(process.env)) if (name.startsWith("AEGIS_")) delete process.env[name];
afterAll(() => rmSync(home, { recursive: true, force: true }));
