import { describe, expect, test } from "bun:test";
import { join } from "node:path";

import { dedupeFindings, toAegisFinding } from "./dedupe.ts";
import { trivyToNormalized } from "./security.ts";
import { findingsToSarif } from "../sarif/builder.ts";
import { renderReportMarkdown } from "../report/markdown.ts";
import { renderReportHtml } from "../report/html.ts";
import { tallySeverities } from "./severity.ts";
import type { ScanReport } from "../report/types.ts";

/**
 * Trimmed `trivy fs --scanners vuln,misconfig --format json` output from Trivy
 * 0.70.0 against a small Terraform / Kubernetes / Dockerfile tree, plus a Helm
 * entry in the older `AVDID` shape and two fake dependency advisories.
 */
const FIXTURE = await Bun.file(join(import.meta.dir, "fixtures", "trivy-fs-vuln-misconfig.json")).text();

function misconfigs(stdout = FIXTURE) {
  return trivyToNormalized(stdout, "", { minVulnSeverity: "high" }).filter((f) => !f.package);
}

describe("trivyToNormalized — misconfigurations", () => {
  test("every failed check becomes a finding; passing checks are dropped", () => {
    const ids = misconfigs().map((f) => f.ruleId);
    expect(ids).toEqual(["DS-0002", "DS-0004", "KSV-0009", "KSV-0012", "KSV-0118", "KSV-0118", "AWS-0107", "AVD-KSV-0017"]);
    expect(ids).not.toContain("DS-0001");
  });

  test("security group open to 0.0.0.0/0: file, line, id, severity, title, resolution", () => {
    const sg = misconfigs().find((f) => f.ruleId === "AWS-0107")!;
    expect(sg).toMatchObject({
      scanner: "trivy",
      severity: "high",
      location: { file: "main.tf", startLine: 7, endLine: 7 },
      message:
        "Security groups should not allow unrestricted ingress to SSH or RDP from any IP address. — Security group rule allows unrestricted ingress from any IP address.",
      fix: "Set a more restrictive CIDR range. See https://avd.aquasec.com/misconfig/aws-0107",
    });
    expect(sg.package).toBeUndefined();
    expect(sg.fingerprint).toMatch(/^[0-9a-f]{12}$/);
  });

  test("Kubernetes hostNetwork and run-as-root are reported with their lines", () => {
    const found = misconfigs();
    expect(found.find((f) => f.ruleId === "KSV-0009")).toMatchObject({
      severity: "high",
      location: { file: "k8s/pod.yaml", startLine: 5, endLine: 9 },
      message: "Access to host network — Pod 'demo' should not set 'spec.template.spec.hostNetwork' to true",
    });
    expect(found.find((f) => f.ruleId === "KSV-0012")).toMatchObject({ severity: "medium", location: { file: "k8s/pod.yaml", startLine: 8 } });
  });

  test("a check without a line keeps the file only", () => {
    const root = misconfigs().find((f) => f.ruleId === "DS-0002")!;
    expect(root.location).toEqual({ file: "Dockerfile" });
    expect(root.severity).toBe("high");
    expect(root.fix).toBe("Add 'USER <non root user name>' line to the Dockerfile. See https://avd.aquasec.com/misconfig/ds-0002");
  });

  test("falls back to AVDID for older Trivy output (Helm)", () => {
    const helm = misconfigs().find((f) => f.ruleId === "AVD-KSV-0017")!;
    expect(helm.location).toEqual({ file: "charts/web/templates/deployment.yaml", startLine: 21, endLine: 34 });
    expect(helm.fix).toContain("securityContext.privileged");
  });

  test("the source lines Trivy quotes (CauseMetadata.Code) never reach a finding", () => {
    expect(FIXTURE).toContain("QUOTED-SOURCE-MARKER");
    const all = trivyToNormalized(FIXTURE, "");
    expect(JSON.stringify(all)).not.toContain("QUOTED-SOURCE-MARKER");
  });

  test("fingerprints are stable, unique per check instance, and ignore wording", () => {
    const a = misconfigs();
    const b = misconfigs();
    expect(a.map((f) => f.fingerprint)).toEqual(b.map((f) => f.fingerprint));
    expect(new Set(a.map((f) => f.fingerprint)).size).toBe(a.length);

    const reworded = FIXTURE.replace("Access to host network", "Host network namespace shared").replace(
      "Do not set 'spec.template.spec.hostNetwork' to true.",
      "Remove hostNetwork.",
    );
    const before = a.find((f) => f.ruleId === "KSV-0009")!;
    const after = misconfigs(reworded).find((f) => f.ruleId === "KSV-0009")!;
    expect(after.message).not.toBe(before.message);
    expect(after.fingerprint).toBe(before.fingerprint);
  });

  test("misconfiguration fingerprints never collide with vulnerability fingerprints", () => {
    const vuln = trivyToNormalized(
      JSON.stringify({ Results: [{ Target: "main.tf", Vulnerabilities: [{ VulnerabilityID: "AWS-0107", Severity: "HIGH", PkgName: "" }] }] }),
      "",
    )[0]!;
    const misconf = misconfigs().find((f) => f.ruleId === "AWS-0107")!;
    expect(vuln.fingerprint).not.toBe(misconf.fingerprint);
  });

  test("the same-tool duplicates survive de-duplication (KSV-0118 on pod and container)", () => {
    const deduped = dedupeFindings(misconfigs());
    expect(deduped.filter((f) => f.ruleId === "KSV-0118")).toHaveLength(2);
    expect(deduped).toHaveLength(misconfigs().length);
  });

  test("tolerates malformed misconfiguration entries", () => {
    const stdout = JSON.stringify({
      Results: [
        { Target: "x.tf", Misconfigurations: [null, "nope", { Severity: "LOW" }, { ID: "X-1", CauseMetadata: { StartLine: -3 } }] },
        { Misconfigurations: [{ ID: "NO-TARGET", Status: "FAIL" }] },
        { Target: "y.yaml", Misconfigurations: "not-an-array" },
      ],
    });
    const found = trivyToNormalized(stdout, "");
    expect(found.map((f) => f.ruleId)).toEqual(["trivy-misconfig", "X-1"]);
    expect(found[0]!.severity).toBe("low");
    expect(found[0]!.fix).toBe("Review the configuration against Trivy check trivy-misconfig.");
    expect(found[1]!.location).toEqual({ file: "x.tf" });
  });
});

describe("trivyToNormalized — one run, two severity floors", () => {
  test("minVulnSeverity drops MEDIUM CVEs but keeps MEDIUM misconfigurations", () => {
    const all = trivyToNormalized(FIXTURE, "", { minVulnSeverity: "high" });
    const vulns = all.filter((f) => f.package);
    expect(vulns.map((f) => f.ruleId)).toEqual(["CVE-2099-0001"]);
    expect(vulns[0]).toMatchObject({ severity: "high", location: { file: "package-lock.json" }, cwe: ["CWE-400"] });
    expect(all.some((f) => !f.package && f.severity === "medium")).toBe(true);
  });

  test("without the option every CVE is kept (previous behaviour)", () => {
    const vulns = trivyToNormalized(FIXTURE, "").filter((f) => f.package);
    expect(vulns.map((f) => f.ruleId)).toEqual(["CVE-2099-0001", "CVE-2099-0002"]);
  });
});

describe("misconfiguration findings in the reports", () => {
  const findings = dedupeFindings(trivyToNormalized(FIXTURE, "", { minVulnSeverity: "high" }));
  const report: ScanReport = {
    repo: "fixture",
    target: "/tmp/fixture",
    date: "2026-01-01",
    startedAt: "2026-01-01T00:00:00.000Z",
    commit: "no-git",
    counts: tallySeverities(findings),
    findings,
    rawFindingCount: findings.length,
    degraded: [],
    skipped: [],
    scanners: [{ name: "trivy", version: "0.70.0", status: "ok", durationMs: 10, detail: "fixture" }],
    durationMs: 10,
    filesScanned: 0,
  };

  test("aegis/v2: file, line, rule id and fix, no package", () => {
    const sg = findings.map(toAegisFinding).find((f) => f.ruleId === "AWS-0107")!;
    expect(sg).toMatchObject({ tool: "trivy", file: "main.tf", line: 7, severity: "high", fix: expect.stringContaining("restrictive CIDR") });
    expect(sg.package).toBeUndefined();
  });

  test("SARIF: region from CauseMetadata, help text from Resolution", () => {
    const sarif = findingsToSarif(findings, "0.0.0", { tools: report.scanners });
    const run = sarif.runs.find((r) => r.tool.driver.name === "trivy")!;
    const result = run.results.find((r) => r.ruleId === "KSV-0009")!;
    expect(result.locations?.[0]?.physicalLocation.region).toEqual({ startLine: 5, endLine: 9 });
    expect(result.level).toBe("error");
    const rule = run.tool.driver.rules.find((r) => r.id === "AWS-0107")!;
    expect(rule.help?.text).toContain("Set a more restrictive CIDR range");
    const noLine = run.results.find((r) => r.ruleId === "DS-0002")!;
    expect(noLine.locations?.[0]?.physicalLocation.region).toBeUndefined();
  });

  test("Markdown and HTML show file:line, title and fix", () => {
    const md = renderReportMarkdown(report);
    expect(md).toContain("main.tf:7");
    expect(md).toContain("Set a more restrictive CIDR range");
    const html = renderReportHtml(report);
    expect(html).toContain("k8s/pod.yaml:5");
    expect(html).toContain("Access to host network");
    expect(html).not.toContain("QUOTED-SOURCE-MARKER");
  });
});
