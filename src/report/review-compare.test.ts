import { describe, expect, test } from "bun:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseReportDocument } from "./document.ts";
import { maintainerDraft, triage } from "./reviewer.ts";
import { describeDelta, findingDelta } from "./compare-findings.ts";
import { writeReportCatalog } from "./catalog.ts";

type F = Record<string, unknown>;
const finding = (o: F): F => ({ tool: "weak-crypto", ruleId: "weak-crypto/x", title: "t", severity: "low", cwe: [], owasp: [], fingerprint: String(Math.random()), tools: [o.tool ?? "weak-crypto"], ...o });
const doc = (findings: F[], extra: F = {}) =>
  parseReportDocument(JSON.stringify({ schema: "aegis/v2", repo: "demo", target: "/t", date: "2026-12-08", findings, tools: [], ...extra }));

describe("triage (item 5)", () => {
  test("highest severity first, then confidence, and each entry names rule, location and a specific reason", () => {
    const d = doc([
      finding({ severity: "low", ruleId: "hardcoded-ip/hardcoded-ipv4", tool: "hardcoded-ip", title: "Hardcoded IPv4 address", file: "web/form.html", line: 9, confidence: "low", likelyFalsePositive: "the address is placeholder text in a form field" }),
      finding({ severity: "medium", ruleId: "zizmor/artipacked", tool: "zizmor", title: "credential persistence through GitHub Actions artifacts", file: ".github/workflows/ci.yml", line: 12, confidence: "medium" }),
      finding({ severity: "high", ruleId: "weak-crypto/a", file: "a.js", line: 1, confidence: "low", likelyFalsePositive: "reason" }),
      finding({ severity: "high", ruleId: "zizmor/unpinned-uses", tool: "zizmor", title: "unpinned action reference", file: ".github/workflows/ci.yml", line: 20, confidence: "high", cwe: ["CWE-829"] }),
      finding({ severity: "critical", ruleId: "trufflehog/AWS", tool: "trufflehog", title: "AWS key", file: "conf/x.env", line: 2 }),
    ]);
    const t = triage(d);
    expect(t.map((e) => e.severity)).toEqual(["critical", "high", "high", "medium", "low"]);
    expect(t[1]!.ruleId).toBe("zizmor/unpinned-uses");
    expect(t[1]!.confidence).toBe("high");
    expect(t[2]!.confidence).toBe("low");
    expect(t[1]!.location).toBe(".github/workflows/ci.yml:20");
    expect(t[1]!.cwe).toEqual(["CWE-829"]);
    expect(t[1]!.reason).toBe("unpinned action reference.");
    expect(t[4]!.reason).toBe("Likely false positive: the address is placeholder text in a form field.");
    expect(t[4]!.likelyFalsePositive).toBe(true);
    expect(new Set(t.map((e) => e.reason)).size).toBe(5);
  });
});

describe("maintainer draft (item 6)", () => {
  test("names rule, severity, CWE, location and an evidence summary", () => {
    const d = doc([finding({ severity: "high", tool: "zizmor", tools: ["zizmor"], ruleId: "zizmor/unpinned-uses", title: "unpinned action reference", file: ".github/workflows/ci.yml", line: 20, cwe: ["CWE-829"], confidence: "medium" })]);
    const draft = maintainerDraft(d, 1)!;
    expect(draft).toContain("- Rule: `zizmor/unpinned-uses` (zizmor)");
    expect(draft).toContain("- Severity: high");
    expect(draft).toContain("- CWE: CWE-829");
    expect(draft).toContain("- Location: `.github/workflows/ci.yml:20`");
    expect(draft).toContain("zizmor reported: unpinned action reference.");
    expect(draft).toContain("Aegis did not send this draft.");
  });

  test("redacts token-like strings and links, and withholds unsafe paths and rule ids", () => {
    const token = "AKIA" + "Q".repeat(16) + "ZZZZ";
    const d = doc([finding({
      severity: "medium", tool: "semgrep", tools: ["semgrep"], ruleId: "evil`rule](http://x)",
      title: `Found ${token} see https://evil.example/x and [click](http://evil) \`code\``,
      file: "../../etc/passwd", line: 3, cwe: ["CWE-79", "<b>"],
    })]);
    const draft = maintainerDraft(d, 1)!;
    expect(draft).not.toContain(token);
    expect(draft).toContain("[redacted]");
    expect(draft).not.toContain("evil.example");
    expect(draft).not.toContain("](");
    expect(draft).not.toContain("passwd");
    expect(draft).toContain("- Location: withheld");
    expect(draft).toContain("- Rule: withheld");
    expect(draft).toContain("- CWE: CWE-79\n");
  });

  test("a likely false positive says so in the draft", () => {
    const d = doc([finding({ severity: "low", ruleId: "hardcoded-ip/hardcoded-ipv4", tool: "hardcoded-ip", file: "f.html", line: 1, likelyFalsePositive: "placeholder text", confidence: "low" })]);
    expect(maintainerDraft(d, 1)).toContain("Aegis marks this as a likely false positive: placeholder text.");
  });
});

describe("compare beyond npm evidence (item 9)", () => {
  const z = (n: number) => finding({ tool: "zizmor", tools: ["zizmor"], ruleId: "zizmor/unpinned-uses", fingerprint: `z${n}`, severity: "high" });
  const b = (n: number) => finding({ tool: "hardcoded-ip", tools: ["hardcoded-ip"], ruleId: "hardcoded-ip/hardcoded-ipv4", fingerprint: `b${n}` });
  const cov = (toolsRun: string[], extra: F = {}) => ({ mode: "full", filesScanned: 1, excluded: {}, toolsRun, toolsSkipped: [], ...extra });

  test("unchanged findings are counted, and new ones from added scanners are attributed to coverage", () => {
    const before = doc([z(1), z(2)], { coverage: cov(["trivy", "zizmor"], { targetConfig: "ignored-flag" }) });
    const after = doc([z(1), z(2), b(1), b(2), b(3)], { coverage: cov(["trivy", "zizmor", "hardcoded-ip"], { targetConfig: "ignored-flag" }) });
    const d = findingDelta(before, after);
    expect([d.added.length, d.removed.length, d.unchanged.length]).toEqual([3, 0, 2]);
    expect(d.scannersAdded).toEqual(["hardcoded-ip"]);
    expect(d.addedByNewScanners).toBe(3);
    const text = describeDelta(d).join("\n");
    expect(text).toContain("3 new, 0 gone, 2 unchanged (zizmor 2)");
    expect(text).toContain("scanner set changed: added hardcoded-ip");
    expect(text).toContain("3 of 3 new finding(s) come only from added scanners");
    expect(text).not.toContain("target configuration changed");
  });

  test("findings that vanish with a dropped scanner are not fixes; a target-config change is flagged", () => {
    const before = doc([z(1), b(1)], { coverage: cov(["zizmor", "hardcoded-ip"], { targetConfig: "honoured" }) });
    const after = doc([z(1)], { coverage: cov(["zizmor"], { targetConfig: "ignored-flag" }) });
    const text = describeDelta(findingDelta(before, after)).join("\n");
    expect(text).toContain("1 of 1 gone finding(s) come only from scanners the later run did not run: less coverage, not fixes");
    expect(text).toContain("target configuration changed: honoured -> ignored-flag");
  });

  test("the compare CLI prints the delta for verified runs, still without claiming a fix", async () => {
    const root = await mkdtemp(join(tmpdir(), "aegis-compare-"));
    try {
      const day = "2026-12-08";
      const runs: [string, F[], string[]][] = [["100000", [z(1)], ["zizmor"]], ["110000", [z(1), b(1)], ["zizmor", "hardcoded-ip"]]];
      for (const [i, [id, findings, ran]] of runs.entries()) {
        await writeReportCatalog({ repo: "demo", date: day, runId: id }, {
          html: "", sarif: {}, summary: {},
          json: { schema: "aegis/v2", repo: "demo", target: "/t", date: day, startedAt: `${day}T1${i}:00:00Z`, findings, tools: [], coverage: cov(ran) },
        }, { root });
      }
      const proc = Bun.spawn([process.execPath, join(import.meta.dir, "..", "cli", "index.ts"), "compare", `demo/${day}/100000`, `demo/${day}/110000`], { env: { ...process.env, AEGIS_HOME: root }, stdout: "pipe", stderr: "pipe", stdin: "ignore" });
      const out = await new Response(proc.stdout).text();
      expect(await proc.exited).toBe(0);
      expect(out).toContain("Inconclusive");
      expect(out).toContain("1 new, 0 gone, 1 unchanged (zizmor 1)");
      expect(out).toContain("scanner set changed: added hardcoded-ip");
      expect(out).not.toContain("Fix evidence found");
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
