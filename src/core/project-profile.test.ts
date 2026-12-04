import { afterEach, beforeEach, describe, expect, test } from "bun:test";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";

import type { NormalizedFinding } from "./findings.ts";
import { applyProjectProfile, detectProjectProfile, evidenceText } from "./project-profile.ts";
import { buildReportDocument, parseReportDocument, reportFromDocument } from "../report/document.ts";
import { renderReportHtml } from "../report/html.ts";
import { renderReportMarkdown } from "../report/markdown.ts";
import { projectRows } from "../report/project.ts";
import type { ScanReport } from "../report/types.ts";

let root: string;

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "aegis-profile-"));
});

afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

async function put(rel: string, content: string): Promise<void> {
  await mkdir(dirname(join(root, rel)), { recursive: true });
  await writeFile(join(root, rel), content);
}

const PUBLISH_CONTAINER = `name: Publish Container
on:
  push:
    branches: [main]
env:
  REGISTRY: ghcr.io
  IMAGE_NAME: acme/app
jobs:
  publish:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      packages: write
    steps:
      - name: Checkout
        uses: actions/checkout@v4
      - name: Extract Docker metadata
        id: meta
        uses: docker/metadata-action@v5
        with:
          images: \${{ env.REGISTRY }}/\${{ env.IMAGE_NAME }}
      - name: Build and push image
        uses: docker/build-push-action@v6
        with:
          context: .
          push: true
          tags: \${{ steps.meta.outputs.tags }}
`;

const RELEASE = `name: Release
on:
  push:
    tags: ["v*"]
jobs:
  release:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@v4
      - name: Publish release
        run: |
          echo "docker pull ghcr.io/acme/app:1.0" >> notes.md
          gh release create "$TAG" --notes-file notes.md
`;

const CI_READ_ONLY = `name: CI
on: [push]
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo "npm publish happens elsewhere"
      # - run: npm publish
      - run: bun test
`;

const CI_UNDECLARED = `name: CI
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: bun test
`;

function zizmor(file: string, ruleId = "zizmor/unpinned-uses"): NormalizedFinding {
  return { scanner: "zizmor", ruleId, message: "unpinned", severity: "high", location: { file, startLine: 1 } };
}

describe("detectProjectProfile", () => {
  test("a private Next.js app that ships a container image and GitHub releases", async () => {
    await put("package.json", JSON.stringify({ name: "app", private: true, dependencies: { next: "16.0.0", react: "19.0.0" } }, null, 2));
    await put("Dockerfile", "ARG BASE=oven/bun:1\nFROM ${BASE} AS build\n");
    await put(".github/workflows/publish.yml", PUBLISH_CONTAINER);
    await put(".github/workflows/release.yml", RELEASE);
    await put(".github/workflows/ci.yml", CI_UNDECLARED);

    const p = await detectProjectProfile(root);
    expect(p.kinds.map((k) => k.label)).toEqual(["Next.js web app", "Container image build (Dockerfile)"]);
    expect(p.kinds[0]!.evidence[0]).toEqual({ file: "package.json", line: 5, text: '"next": "16.0.0",' });
    expect(p.kinds[1]!.evidence[0]).toEqual({ file: "Dockerfile", line: 2, text: "FROM ${BASE} AS build" });

    expect(p.ships.map((s) => [s.kind, s.name, s.workflow])).toEqual([
      ["container", "ghcr.io/acme/app", ".github/workflows/publish.yml"],
      ["github-release", undefined, ".github/workflows/release.yml"],
    ]);
    // The action and its `push: true`.
    expect(p.ships[0]!.evidence.map((e) => e.line)).toEqual([23, 26]);
    // The echo that mentions "docker pull" is not a publish; the gh line is.
    expect(p.ships[1]!.evidence.map((e) => e.line)).toEqual([15]);

    expect(p.notShipped.map((n) => n.evidence[0])).toEqual([{ file: "package.json", line: 3, text: '"private": true,' }]);
    expect(p.workflows.find((w) => w.file.endsWith("publish.yml"))!.writePermissions).toEqual(["packages"]);
    expect(p.workflows.find((w) => w.file.endsWith("ci.yml"))!.readOnly).toBe(false);
  });

  test("an npm CLI that publishes itself is named from package.json", async () => {
    await put("package.json", JSON.stringify({ name: "@acme/tool", bin: { acme: "bin/acme.js" } }, null, 2));
    await put(".github/workflows/release.yml", "jobs:\n  r:\n    steps:\n      - run: npm publish --provenance --access public\n");
    const p = await detectProjectProfile(root);
    expect(p.kinds.map((k) => k.label)).toEqual(["CLI (`acme`)"]);
    expect(p.ships.map((s) => [s.kind, s.name])).toEqual([["npm", "@acme/tool"]]);
    expect(p.notShipped).toEqual([]);
  });

  test("a publish from a private root names no package and keeps npm as shipped", async () => {
    await put("package.json", JSON.stringify({ name: "monorepo", private: true }, null, 2));
    await put(".github/workflows/release.yml", "jobs:\n  r:\n    steps:\n      - run: pnpm -r publish\n");
    const p = await detectProjectProfile(root);
    expect(p.ships.map((s) => [s.kind, s.name])).toEqual([["npm", undefined]]);
    // Still true: the root package itself is not published.
    expect(p.notShipped.map((n) => n.label)).toEqual(['npm: the root package "monorepo" is private, so npm refuses to publish it']);
  });

  test("a step that runs a release script counts only when the script publishes; the working directory names the package", async () => {
    await put("package.json", JSON.stringify({ name: "mono", private: true, workspaces: ["packages/*"] }, null, 2));
    await put("packages/core/package.json", JSON.stringify({ name: "@acme/core", version: "1.0.0" }, null, 2));
    await put("scripts/publish-if-needed.sh", "#!/bin/sh\n# npm publish is guarded below\necho checking\nnpm publish --provenance\n");
    await put("scripts/lint.sh", "#!/bin/sh\necho npm publish\nbun run lint\n");
    await put(
      ".github/workflows/publish.yml",
      [
        "jobs:",
        "  publish:",
        "    steps:",
        "      - name: Publish core",
        "        run: ../../scripts/publish-if-needed.sh @acme/core",
        "        working-directory: packages/core",
        "      - name: Lint",
        "        run: ./scripts/lint.sh",
        "      - name: Escape",
        "        run: ../../../etc/evil.sh",
        "",
      ].join("\n"),
    );
    const p = await detectProjectProfile(root);
    expect(p.ships.map((s) => [s.kind, s.name])).toEqual([["npm", "@acme/core"]]);
    expect(p.ships[0]!.evidence.map((e) => `${e.file}:${e.line}`)).toEqual([
      ".github/workflows/publish.yml:5",
      "scripts/publish-if-needed.sh:4",
      "packages/core/package.json:2",
    ]);
    expect(p.notShipped.map((n) => n.label)).toEqual(['npm: the root package "mono" is private, so npm refuses to publish it']);
  });

  test("a settings.json copy of ~/.claude is named as such", async () => {
    await put("settings.json", JSON.stringify({ $schema: "https://json.schemastore.org/claude-code-settings.json", model: "opus" }, null, 2));
    const p = await detectProjectProfile(root);
    expect(p.kinds.map((k) => `${k.label} ${k.evidence[0]!.file}:${k.evidence[0]!.line}`)).toEqual([
      "Claude Code settings (a copy of ~/.claude) settings.json:2",
    ]);
  });

  test("comments and echoed text are not publishes", async () => {
    await put(".github/workflows/ci.yml", CI_READ_ONLY);
    const p = await detectProjectProfile(root);
    expect(p.ships).toEqual([]);
    expect(p.workflows).toEqual([{ file: ".github/workflows/ci.yml", publishes: [], writePermissions: [], readOnly: true }]);
  });

  test("a repository with nothing recognizable says so instead of guessing", async () => {
    await put("notes.txt", "hello");
    const p = await detectProjectProfile(root);
    expect(p).toEqual({ kinds: [], ships: [], notShipped: [], workflows: [] });
    const rows = projectRows({ project: p } as ScanReport);
    expect(rows).toEqual([
      { label: "What it is", value: "not identified from the files Aegis reads" },
      { label: "Publishes", value: "nothing Aegis recognizes in .github/workflows" },
      expect.objectContaining({ label: "Read from" }),
    ]);
  });

  test("evidence text is one short line with credential-shaped runs blanked", () => {
    expect(evidenceText("  run:   npm publish --//registry.npmjs.org/:_authToken=" + "a1B2".repeat(10))).toBe(
      "run: npm publish --//registry.npmjs.org/:_authToken=[redacted]",
    );
    expect(evidenceText("ab ".repeat(100)).length).toBe(120);
    // An action pinned to a commit keeps its SHA: it is evidence, not a secret.
    const sha = "0123456789abcdef".repeat(2) + "01234567";
    expect(evidenceText(`uses: actions/checkout@${sha} # v4`)).toBe(`uses: actions/checkout@${sha} # v4`);
  });
});

describe("applyProjectProfile", () => {
  test("names what a publishing workflow ships; lowers unpinned-uses only in a read-only one", async () => {
    await put(".github/workflows/publish.yml", PUBLISH_CONTAINER);
    await put(".github/workflows/ci.yml", CI_READ_ONLY);
    await put(".github/workflows/build.yml", CI_UNDECLARED);
    const p = await detectProjectProfile(root);

    const publish = applyProjectProfile(zizmor(".github/workflows/publish.yml"), p);
    expect(publish.severity).toBe("high");
    expect(publish.projectNote).toBe("this workflow publishes the container image ghcr.io/acme/app");

    const ci = applyProjectProfile(zizmor(".github/workflows/ci.yml"), p);
    expect([ci.severity, ci.originalSeverity, ci.projectNote]).toEqual(["medium", "high", "read-only workflow that publishes nothing; was high"]);

    // Token permissions not declared: the default may be write, so nothing changes.
    expect(applyProjectProfile(zizmor(".github/workflows/build.yml"), p)).toEqual(zizmor(".github/workflows/build.yml"));
    // Other rules and other files are untouched.
    expect(applyProjectProfile(zizmor(".github/workflows/ci.yml", "zizmor/artipacked"), p).severity).toBe("high");
    const src: NormalizedFinding = { scanner: "semgrep", ruleId: "x", message: "m", severity: "high", location: { file: "src/a.ts" } };
    expect(applyProjectProfile(src, p)).toBe(src);
  });
});

describe("the profile in reports", () => {
  test("survives report.json, and the Markdown and HTML reports show it with its evidence", async () => {
    await put("package.json", JSON.stringify({ name: "app", private: true }, null, 2));
    await put(".github/workflows/publish.yml", PUBLISH_CONTAINER);
    const project = await detectProjectProfile(root);
    const finding = applyProjectProfile(zizmor(".github/workflows/publish.yml"), project);
    const report: ScanReport = {
      repo: "app", target: root, date: "2026-12-04", commit: "abc", counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      findings: [{ ...finding, fingerprint: "f1" }], degraded: [], scanners: [], project,
    };
    const loaded = parseReportDocument(JSON.stringify(buildReportDocument(report, "1.0.0")));
    expect(loaded.project).toEqual(project);
    expect(loaded.findings[0]!.projectNote).toBe("this workflow publishes the container image ghcr.io/acme/app");

    const md = renderReportMarkdown(reportFromDocument(loaded));
    expect(md).toContain("## Project");
    expect(md).toContain("container image ghcr.io/acme/app — .github/workflows/publish.yml:23");
    expect(md).toContain("package.json:3");
    expect(md).toContain("this workflow publishes the container image ghcr.io/acme/app");
    const html = renderReportHtml(reportFromDocument(loaded));
    expect(html).toContain("<h2>Project</h2>");
    expect(html).toContain("ghcr.io/acme/app");

    // Hostile values are rebuilt as plain strings and escaped on render.
    const hostile = JSON.parse(JSON.stringify(buildReportDocument(report, "1.0.0")));
    hostile.project.kinds = [{ label: "<script>x</script>", evidence: [{ file: 1, line: "2", text: null }] }];
    hostile.project.ships = [{ kind: "rubygems", workflow: "w" }];
    const parsed = parseReportDocument(JSON.stringify(hostile));
    expect(parsed.project!.kinds[0]!.evidence[0]).toEqual({ file: "", text: "" });
    expect(parsed.project!.ships).toEqual([]);
    expect(renderReportHtml(reportFromDocument(parsed))).not.toContain("<script>x</script>");
  });
});
