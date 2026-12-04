import { afterEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import { SEMGREP_CONFIGS, semgrepArgv, semgrepScanFlags } from "../lib/scanner.ts";
import { detectSemgrepPacks, looksLikeKubernetesManifest, packForFileName, semgrepPacksFor } from "./semgrep-packs.ts";

const dirs: string[] = [];
async function tree(files: Record<string, string>): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "aegis-packs-"));
  dirs.push(dir);
  for (const [name, body] of Object.entries(files)) {
    await mkdir(dirname(join(dir, name)), { recursive: true });
    await Bun.write(join(dir, name), body);
  }
  return dir;
}

afterEach(async () => {
  while (dirs.length > 0) await rm(dirs.pop()!, { recursive: true, force: true });
});

const POD = "apiVersion: v1\nkind: Pod\nmetadata:\n  name: demo\n";

describe("packForFileName", () => {
  test("maps names and extensions to packs", () => {
    expect(packForFileName("app.py")).toBe("p/python");
    expect(packForFileName("main.go")).toBe("p/golang");
    expect(packForFileName("App.java")).toBe("p/java");
    expect(packForFileName("index.ts")).toBe("p/typescript");
    expect(packForFileName("View.tsx")).toBe("p/typescript");
    expect(packForFileName("types.d.ts")).toBeUndefined();
    expect(packForFileName("Dockerfile")).toBe("p/dockerfile");
    expect(packForFileName("Dockerfile.prod")).toBe("p/dockerfile");
    expect(packForFileName("Containerfile")).toBe("p/dockerfile");
    expect(packForFileName("api.dockerfile")).toBe("p/dockerfile");
    expect(packForFileName("docker-compose.yml")).toBe("p/docker-compose");
    expect(packForFileName("docker-compose.override.yaml")).toBe("p/docker-compose");
    expect(packForFileName("compose.yaml")).toBe("p/docker-compose");
    expect(packForFileName("Chart.yaml")).toBe("p/kubernetes");
    expect(packForFileName("main.tf")).toBe("p/terraform");
    expect(packForFileName("deploy.yaml")).toBe("yaml");
    expect(packForFileName("index.js")).toBeUndefined();
    expect(packForFileName("README")).toBeUndefined();
    expect(packForFileName(".py")).toBeUndefined();
  });

  test("looksLikeKubernetesManifest needs top-level apiVersion and kind", () => {
    expect(looksLikeKubernetesManifest(POD)).toBe(true);
    expect(looksLikeKubernetesManifest("---\n# c\nkind: Service\napiVersion: v1\n")).toBe(true);
    expect(looksLikeKubernetesManifest("name: CI\non: push\njobs: {}\n")).toBe(false);
    expect(looksLikeKubernetesManifest("spec:\n  apiVersion: v1\n  kind: X\n")).toBe(false);
  });
});

describe("detectSemgrepPacks", () => {
  test("a JS-only tree adds nothing; the base packs are always first", async () => {
    const dir = await tree({ "index.js": "1", "package.json": "{}" });
    expect(await detectSemgrepPacks(dir)).toEqual([]);
    expect(await semgrepPacksFor(dir)).toEqual([...SEMGREP_CONFIGS]);
  });

  test("finds languages and IaC anywhere in the tree, in a fixed order", async () => {
    const dir = await tree({
      "infra/main.tf": "",
      "svc/api/main.go": "",
      "k8s/deploy.yaml": POD,
      "web/src/app.ts": "",
      "Dockerfile": "FROM scratch\n",
      "tools/gen.py": "",
      ".github/workflows/ci.yml": "on: push\n",
    });
    expect(await detectSemgrepPacks(dir)).toEqual(["p/python", "p/golang", "p/typescript", "p/dockerfile", "p/kubernetes", "p/terraform"]);
  });

  test("a YAML file that is not a manifest does not add p/kubernetes", async () => {
    const dir = await tree({ "config.yaml": "name: x\nvalue: 1\n" });
    expect(await detectSemgrepPacks(dir)).toEqual([]);
  });

  test("skips vendored / build directories and exclude_paths", async () => {
    const dir = await tree({
      "node_modules/pkg/x.py": "",
      "vendor/lib/y.go": "",
      ".terraform/modules/z.tf": "",
      "legacy/old.java": "",
    });
    expect(await detectSemgrepPacks(dir)).toEqual(["p/java"]);
    expect(await detectSemgrepPacks(dir, { excludePaths: ["legacy/"] })).toEqual([]);
  });

  test("does not follow symlinks", async () => {
    const outside = await tree({ "a.py": "" });
    const dir = await tree({ "readme.md": "" });
    await symlink(outside, join(dir, "linked"));
    expect(await detectSemgrepPacks(dir)).toEqual([]);
  });

  test("the walk is bounded by depth and entry count", async () => {
    const deep = await tree({ "a/b/c/d/x.py": "", "top.go": "" });
    expect(await detectSemgrepPacks(deep, { limits: { maxDepth: 2 } })).toEqual(["p/golang"]);
    expect(await detectSemgrepPacks(deep, { limits: { maxDepth: 4 } })).toEqual(["p/python", "p/golang"]);
    expect(await detectSemgrepPacks(deep, { limits: { maxEntries: 0 } })).toEqual([]);
  });

  test("a missing root yields no packs instead of throwing", async () => {
    expect(await detectSemgrepPacks(join(tmpdir(), "aegis-packs-does-not-exist"))).toEqual([]);
  });
});

describe("semgrep argv and cache config", () => {
  test("argv carries every pack, in order, before the JSON flags", () => {
    const argv = semgrepArgv("semgrep", "/repo", [...SEMGREP_CONFIGS, "p/python", "p/terraform"]);
    expect(argv).toEqual([
      "semgrep", "scan",
      "--config=p/security-audit", "--config=p/secrets", "--config=p/javascript", "--config=p/python", "--config=p/terraform",
      "--json", "--metrics=off", "/repo",
    ]);
  });

  test("the default argv is unchanged", () => {
    expect(semgrepArgv("semgrep", "/repo")).toEqual([
      "semgrep", "scan", "--config=p/security-audit", "--config=p/secrets", "--config=p/javascript", "--json", "--metrics=off", "/repo",
    ]);
  });

  test("the cache config string differs when the packs differ", () => {
    expect(semgrepScanFlags([...SEMGREP_CONFIGS]).join("|")).not.toBe(semgrepScanFlags([...SEMGREP_CONFIGS, "p/golang"]).join("|"));
  });
});
