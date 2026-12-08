import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import { mkdtemp, rm, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseReportFlags, runReport } from "./report.ts";
import { buildReportDocument, parseReportDocument } from "../report/document.ts";
import { resolveCatalogRun, writeReportCatalog } from "../report/catalog.ts";
import type { ScanReport } from "../report/types.ts";

function sampleReport(): ScanReport {
  return {
    repo: "demo",
    target: "/tmp/demo",
    date: "2026-12-04",
    startedAt: "2026-12-04T00:00:00.000Z",
    commit: "abc1234",
    counts: { critical: 0, high: 2, medium: 0, low: 0, info: 0 },
    findings: [
      {
        scanner: "trufflehog",
        ruleId: "trufflehog/PrivateKey",
        message: "Secret detected (not verified; verification is off): PrivateKey",
        severity: "high",
        location: { file: "certs/server.key", startLine: 1 },
        fingerprint: "aaaaaaaaaaaa",
        cwe: ["CWE-798"],
        tools: ["gitleaks-replacement", "trufflehog"],
        secretHash: "f".repeat(64),
      },
      {
        scanner: "semgrep",
        ruleId: "semgrep/sqli",
        message: "SQL | injection",
        severity: "high",
        location: { file: "app/db.js", startLine: 10 },
        fingerprint: "bbbbbbbbbbbb",
        cwe: ["CWE-89"],
        owasp: ["A03:2021 - Injection"],
        tools: ["semgrep"],
      },
    ],
    rawFindingCount: 3,
    degraded: ["trivy"],
    skipped: ["njsscan"],
    scanners: [
      { name: "trivy", version: "0.70.0", status: "timeout", durationMs: 1000, error: "timed out after 1s" },
      { name: "njsscan", version: "not installed", status: "skipped", durationMs: 0, installHint: "pipx install njsscan" },
    ],
  };
}

describe("parseReportFlags", () => {
  test("defaults to markdown and takes the run positionally", () => {
    const flags = parseReportFlags(["latest"]);
    expect(flags.run).toBe("latest");
    expect(flags.format).toBe("md");
    expect(flags.usageErrors).toEqual([]);
  });

  test("accepts every documented format, -f and --format=", () => {
    for (const f of ["html", "md", "sarif", "json"]) {
      expect(parseReportFlags(["x", "--format", f]).format).toBe(f as never);
    }
    expect(parseReportFlags(["x", "-f", "json"]).format).toBe("json");
    expect(parseReportFlags(["x", "--format=sarif"]).format).toBe("sarif");
  });

  test("usage errors: bad format, unknown flag, missing run, extra positional", () => {
    expect(parseReportFlags(["x", "--format", "pdf"]).usageErrors[0]).toContain("Unsupported format");
    expect(parseReportFlags(["x", "--input", "a"]).usageErrors[0]).toContain("Unknown flag");
    expect(parseReportFlags([]).usageErrors[0]).toContain("Missing <run>");
    expect(parseReportFlags(["a", "b"]).usageErrors[0]).toContain("Unexpected argument");
  });

  test("--min-severity and --limit parse, and reject bad values", () => {
    const flags = parseReportFlags(["x", "--min-severity=high", "--limit", "5"]);
    expect(flags.usageErrors).toEqual([]);
    expect(flags.minSeverity).toBe("high");
    expect(flags.limit).toBe(5);
    expect(parseReportFlags(["x", "--min-severity", "severe"]).usageErrors[0]).toContain("Unknown severity");
    expect(parseReportFlags(["x", "--limit", "0"]).usageErrors[0]).toContain("positive integer");
    expect(parseReportFlags(["x", "--limit", "2x"]).usageErrors[0]).toContain("positive integer");
  });

  test("--help is help, not a run", () => {
    const flags = parseReportFlags(["--help"]);
    expect(flags.help).toBe(true);
    expect(flags.usageErrors).toEqual([]);
  });
});

describe("report document", () => {
  test("aegis/v2 document never contains the secret hash", () => {
    const doc = buildReportDocument(sampleReport(), "1.0.0");
    expect(doc.schema).toBe("aegis/v2");
    expect(JSON.stringify(doc)).not.toContain("f".repeat(64));
    expect(doc.findings[0]).toMatchObject({
      tool: "trufflehog",
      file: "certs/server.key",
      line: 1,
      cwe: ["CWE-798"],
      tools: ["gitleaks-replacement", "trufflehog"],
    });
    expect(doc.rawFindingCount).toBe(3);
    expect(doc.skipped).toEqual(["njsscan"]);
  });

  test("parseReportDocument rejects other schemas", () => {
    expect(() => parseReportDocument("{}")).toThrow("aegis/v2");
    expect(() => parseReportDocument("nope")).toThrow("JSON");
  });
});

describe("aegis report <run>", () => {
  let home: string;
  let prevHome: string | undefined;
  let out: string[];
  let outSpy: ReturnType<typeof spyOn>;
  let errSpy: ReturnType<typeof spyOn>;

  beforeEach(async () => {
    home = await mkdtemp(join(tmpdir(), "aegis-report-"));
    prevHome = process.env.AEGIS_HOME;
    process.env.AEGIS_HOME = home;
    out = [];
    outSpy = spyOn(process.stdout, "write").mockImplementation(((chunk: string) => {
      out.push(String(chunk));
      return true;
    }) as never);
    errSpy = spyOn(process.stderr, "write").mockImplementation((() => true) as never);
  });

  afterEach(async () => {
    outSpy.mockRestore();
    errSpy.mockRestore();
    if (prevHome === undefined) delete process.env.AEGIS_HOME;
    else process.env.AEGIS_HOME = prevHome;
    await rm(home, { recursive: true, force: true });
  });

  async function catalog(runId: string, date = "2026-12-04", repo = "demo"): Promise<string> {
    const report = { ...sampleReport(), repo, date };
    return writeReportCatalog(
      { repo, date, runId },
      { json: buildReportDocument(report, "1.0.0"), html: "<html></html>", sarif: {}, summary: {} },
    );
  }

  test("resolveCatalogRun: latest, repo, repo/date, repo/date/run, and a path", async () => {
    await catalog("010000");
    const newest = await catalog("020000");
    const other = await catalog("000001", "2026-12-05", "other");
    expect(await resolveCatalogRun("latest")).toBe(other);
    expect(await resolveCatalogRun("demo")).toBe(newest);
    expect(await resolveCatalogRun("demo/2026-12-04")).toBe(newest);
    expect(await resolveCatalogRun("demo/2026-12-04/010000")).toBe(join(home, "demo", "2026-12-04", "010000"));
    expect(await resolveCatalogRun(newest)).toBe(newest);
    expect(await resolveCatalogRun(join(newest, "report.json"))).toBe(newest);
    expect(await resolveCatalogRun("missing")).toBeNull();
    expect(await resolveCatalogRun("demo/../..")).toBeNull();
  });

  test("renders json, sarif, md and html from report.json", async () => {
    await catalog("010000");

    expect(await runReport(parseReportFlags(["demo", "--format", "json"]))).toBe(0);
    const doc = JSON.parse(out.join(""));
    expect(doc.schema).toBe("aegis/v2");
    expect(doc.findings).toHaveLength(2);

    out.length = 0;
    expect(await runReport(parseReportFlags(["demo", "--format", "sarif"]))).toBe(0);
    const sarif = JSON.parse(out.join(""));
    expect(sarif.version).toBe("2.1.0");
    // One run per tool; results stay with the tool that reported them.
    const results = sarif.runs.flatMap((r: { results: unknown[] }) => r.results);
    expect(results).toHaveLength(2);
    const th = sarif.runs.find((r: { tool: { driver: { name: string } } }) => r.tool.driver.name === "trufflehog");
    expect(th.results[0].properties.cwe).toEqual(["CWE-798"]);
    expect(th.results[0].properties.scanner).toBe("trufflehog");

    out.length = 0;
    expect(await runReport(parseReportFlags(["demo"]))).toBe(0);
    const md = out.join("");
    expect(md).toContain("# Aegis scan — demo");
    expect(md).toContain("SQL \\| injection");
    expect(md).toContain("3 before de-duplication");
    expect(md).toContain("install: pipx install njsscan");
    expect(md).toContain("timed out after 1s");

    out.length = 0;
    expect(await runReport(parseReportFlags(["demo", "--format", "html"]))).toBe(0);
    const html = out.join("");
    expect(html).toContain("<!doctype html>");
    expect(html).toContain("also: gitleaks-replacement");
    expect(html).toContain("Skipped (not installed): njsscan");
  });

  test("--min-severity and --limit filter the listed findings, not the counts", async () => {
    await catalog("010000");
    expect(await runReport(parseReportFlags(["demo", "--limit", "1"]))).toBe(0);
    const md = out.join("");
    expect(md).toContain("Showing 1 of 2 findings, worst first");
    expect(md).toContain("- Findings: 2 (3 before de-duplication)");

    out.length = 0;
    expect(await runReport(parseReportFlags(["demo", "--min-severity", "critical", "--format", "json"]))).toBe(0);
    const doc = JSON.parse(out.join(""));
    expect(doc.findings).toHaveLength(0);
    expect(doc.counts.high).toBe(2);
  });

  test("--output writes a file", async () => {
    await catalog("010000");
    const dest = join(home, "out.md");
    expect(await runReport(parseReportFlags(["latest", "-o", dest]))).toBe(0);
    expect(await Bun.file(dest).text()).toContain("# Aegis scan");
    expect((await stat(dest)).mode & 0o777).toBe(0o600);
  });

  test("refuses changed catalog bytes by ID or explicit path", async () => {
    const dir = await catalog("010000");
    const path = join(dir, "report.json");
    await writeFile(path, JSON.stringify({ schema: "aegis/v2", findings: [], tools: [] }));
    for (const ref of ["demo/2026-12-04/010000", path]) {
      expect(await runReport(parseReportFlags([ref, "--format", "json"]))).toBe(1);
    }
    expect(out).toEqual([]);
  });

  test("legacy reports remain viewable with an unverified warning", async () => {
    const dir = await catalog("010000");
    await unlink(join(dir, "metadata.json"));
    expect(await runReport(parseReportFlags(["latest"]))).toBe(0);
    expect(out.join("")).toContain("# Aegis scan — demo");
    expect(errSpy.mock.calls.flat().join("")).toContain("Unverified");
  });

  test("exit 1 for an unknown run, 2 for a usage error", async () => {
    expect(await runReport(parseReportFlags(["nothing-here"]))).toBe(1);
    expect(await runReport(parseReportFlags(["x", "--format", "pdf"]))).toBe(2);
  });

  test("exit 1 when a run directory predates report.json", async () => {
    const dir = await writeReportCatalog({ repo: "old", date: "2026-01-01", runId: "000000" }, { html: "", sarif: {}, summary: {} });
    expect(await runReport(parseReportFlags([dir]))).toBe(1);
  });

  test("a report larger than a pipe buffer reaches a piped reader whole", async () => {
    // process.exit() used to drop what the pipe had not read yet: output stopped at 128 KB.
    const base = sampleReport();
    const findings = Array.from({ length: 1500 }, (_, i) => ({
      ...base.findings[1]!,
      location: { file: `app/module-${i}.js`, startLine: i + 1 },
      fingerprint: i.toString(16).padStart(12, "0"),
    }));
    const report = { ...base, findings, counts: { ...base.counts, high: findings.length } };
    await writeReportCatalog(
      { repo: "big", date: "2026-12-04", runId: "010000" },
      { json: buildReportDocument(report, "1.0.0"), html: "<html></html>", sarif: {}, summary: {} },
    );
    const cli = join(import.meta.dir, "index.ts");
    const proc = Bun.spawn([process.execPath, cli, "report", "big", "--format", "sarif"], {
      env: { ...process.env, AEGIS_HOME: home },
      stdout: "pipe",
      stderr: "ignore",
    });
    const text = await new Response(proc.stdout).text();
    expect(await proc.exited).toBe(0);
    expect(text.length).toBeGreaterThan(128 * 1024);
    const sarif = JSON.parse(text);
    expect(sarif.runs.flatMap((r: { results: unknown[] }) => r.results)).toHaveLength(1500);
  });
});
