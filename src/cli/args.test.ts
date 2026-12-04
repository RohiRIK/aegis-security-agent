import { afterEach, describe, expect, test } from "bun:test";

import { expandEqualsFlags } from "./args.ts";
import { parseScanFlags } from "./scan.ts";
import { parseToolsFlags } from "./tools.ts";
import { c, colorEnabled } from "../lib/ui.ts";

describe("expandEqualsFlags", () => {
  test("splits long flags at the first =, leaves the rest alone", () => {
    expect(expandEqualsFlags(["--target=./a=b", "-o", "x.md", "pos", "--json"])).toEqual([
      "--target", "./a=b", "-o", "x.md", "pos", "--json",
    ]);
    expect(expandEqualsFlags(["--tool="])).toEqual(["--tool", ""]);
    expect(expandEqualsFlags(["-t=x", "a=b"])).toEqual(["-t=x", "a=b"]);
  });

  test("every scan value flag accepts --flag=value", () => {
    const flags = parseScanFlags([
      "--target=/tmp/x", "--out=r.md", "--timeout=30", "--scanners=semgrep,trivy",
      "--scanner-disable=trivy", "--max-repo-size-mb=10", "--branch=dev", "--subpath=src",
    ]);
    expect(flags.usageErrors).toEqual([]);
    expect(flags.target).toBe("/tmp/x");
    expect(flags.out).toBe("r.md");
    expect(flags.timeoutSec).toBe(30);
    expect(flags.selection?.only).toEqual(["semgrep", "trivy"]);
    expect(flags.selection?.disabled).toEqual(["trivy"]);
    expect(flags.maxRepoSizeMb).toBe(10);
    expect(flags.branch).toBe("dev");
    expect(flags.subpath).toBe("src");
  });

  test("tools --tool= still works and an empty value is a usage error", () => {
    expect(parseToolsFlags(["--tool=semgrep"]).tool).toBe("semgrep");
    expect(parseToolsFlags(["--tool="]).usageErrors?.[0]).toContain("needs a tool name");
  });
});

describe("scan --summary", () => {
  test("parses, and is a usage error together with --json", () => {
    expect(parseScanFlags(["--summary"]).summary).toBe(true);
    expect(parseScanFlags(["--summary", "--json"]).usageErrors?.[0]).toContain("pick one");
  });
});

describe("colour output", () => {
  const saved = { NO_COLOR: process.env.NO_COLOR, FORCE_COLOR: process.env.FORCE_COLOR };
  afterEach(() => {
    for (const [k, v] of Object.entries(saved)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  });

  test("NO_COLOR wins, FORCE_COLOR forces, otherwise follow the TTY", () => {
    process.env.FORCE_COLOR = "1";
    process.env.NO_COLOR = "1";
    expect(colorEnabled()).toBe(false);
    expect(c.red("x")).toBe("x");

    delete process.env.NO_COLOR;
    expect(colorEnabled()).toBe(true);
    expect(c.red("x")).toBe("\x1b[31mx\x1b[0m");

    process.env.FORCE_COLOR = "0";
    expect(colorEnabled()).toBe(process.stdout.isTTY === true);
  });
});
