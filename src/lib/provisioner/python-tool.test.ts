import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { join, resolve } from "node:path";

import { ownSemgrepPathEnv } from "./python-tool.ts";

describe("ownSemgrepPathEnv", () => {
  const original = process.env.AEGIS_TOOLS_DIR;
  const bin = "/aegis-tools/python/bin";

  beforeEach(() => {
    process.env.AEGIS_TOOLS_DIR = "/aegis-tools";
  });

  afterEach(() => {
    if (original === undefined) delete process.env.AEGIS_TOOLS_DIR;
    else process.env.AEGIS_TOOLS_DIR = original;
  });

  test("puts Aegis's folder first for its own Semgrep", () => {
    expect(ownSemgrepPathEnv(join(bin, "semgrep"), "/other:/usr/bin")).toEqual({ PATH: `${bin}:/other:/usr/bin` });
  });

  test("leaves every other command alone", () => {
    for (const command of ["semgrep", "/other/semgrep", join(bin, "zizmor"), "git", undefined]) {
      expect(ownSemgrepPathEnv(command, "/usr/bin")).toEqual({});
    }
  });

  test("never adds an entry that means the current directory", () => {
    expect(ownSemgrepPathEnv(join(bin, "semgrep"), "")).toEqual({ PATH: bin });

    process.env.AEGIS_TOOLS_DIR = "tools";
    expect(ownSemgrepPathEnv("tools/python/bin/semgrep", "/usr/bin")).toEqual({ PATH: `${resolve("tools/python/bin")}:/usr/bin` });

    process.env.AEGIS_TOOLS_DIR = "/a:b";
    expect(ownSemgrepPathEnv("/a:b/python/bin/semgrep", "/usr/bin")).toEqual({});
  });
});
