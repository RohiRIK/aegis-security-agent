import { expect, test } from "bun:test";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeReportCatalog } from "../report/catalog.ts";

const cli = join(import.meta.dir, "index.ts");

test("private history lists runs without finding data; comparison keeps the changed middle run visible", async () => {
  const root = await mkdtemp(join(tmpdir(), "aegis-history-"));
  try {
    const day = "2026-12-04";
    const refs = ["100000", "110000", "120000"].map(id => `demo/${day}/${id}`);
    for (const [i, id] of ["100000", "110000", "120000"].entries()) {
      const dir = await writeReportCatalog({ repo: "demo", date: day, runId: id }, {
        html: "", sarif: {}, summary: {},
        json: { schema: "aegis/v2", repo: "demo", target: "/private/never-print", date: day,
          startedAt: `${day}T${10+i}:00:00Z`, findings: [], tools: [] },
      }, { root });
      if (i === 1) await writeFile(join(dir, "report.json"), "changed");
    }
    const run = async (...args: string[]) => {
      const proc = Bun.spawn([process.execPath, cli, ...args], { env: { ...process.env, AEGIS_HOME: root }, stdout: "pipe", stderr: "pipe", stdin: "ignore" });
      const [out, err, code] = await Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
      return { out, err, code };
    };
    const listed = await run("history", "demo");
    expect(listed.code).toBe(0);
    for (const ref of refs) expect(listed.out).toContain(ref);
    expect(listed.out).not.toContain("never-print");
    const compared = await run("compare", refs[2]!, refs[0]!, refs[1]!);
    expect(compared.code).toBe(0);
    expect(compared.out.indexOf(refs[0]!)).toBeLessThan(compared.out.indexOf(refs[1]!));
    expect(compared.out).toContain("integrity-mismatch");
    expect(compared.out.match(/Inconclusive/g)).toHaveLength(2);
    const unverifiedReview = await run("review", "triage", refs[1]!);
    expect(unverifiedReview.code).toBe(1);
    expect(unverifiedReview.out).toBe("");
    expect(unverifiedReview.err).toContain("integrity-mismatch");
    expect((await run("compare", refs[0]!, refs[0]!)).code).toBe(2);
    expect((await run("compare")).code).toBe(2);
  } finally { await rm(root, { recursive: true, force: true }); }
});
