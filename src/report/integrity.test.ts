import { expect, test } from "bun:test";
import { mkdtemp, readFile, writeFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { writeReportCatalog } from "./catalog.ts";
import { readSavedEvidence } from "./integrity.ts";

const input = { repo: "example", date: "2026-01-01", runId: "123456" };
const ref = "example/2026-01-01/123456";
const artifacts = { html: "", sarif: {}, summary: {}, json: { schema: "aegis/v2", findings: [], tools: [] } };
const scratch = () => mkdtemp(join(tmpdir(), "aegis-evidence-"));

test("same saved bytes verify; changed bytes are rejected before parsing", async () => {
  const root = await scratch();
  const run = await writeReportCatalog(input, artifacts, { root });
  expect((await readSavedEvidence(root, ref)).status).toBe("verified");
  expect((await stat(join(run, "metadata.json"))).mode & 0o777).toBe(0o600);
  await writeFile(join(run, "report.json"), "not JSON");
  expect((await readSavedEvidence(root, ref)).status).toBe("integrity-mismatch");
});

test("legacy without saved metadata stays unverified and refs are confined", async () => {
  const root = await scratch();
  await writeReportCatalog(input, { ...artifacts, json: undefined }, { root });
  expect((await readSavedEvidence(root, ref)).status).toBe("unverified");
  expect((await readSavedEvidence(root, "../2026-01-01/123456")).status).toBe("unverified");
});

test("concurrent writers cannot overwrite an explicit run", async () => {
  const root = await scratch();
  const results = await Promise.allSettled([
    writeReportCatalog(input, artifacts, { root }),
    writeReportCatalog(input, { ...artifacts, json: { alternate: true } }, { root }),
  ]);
  const saved = results.flatMap(x => x.status === "fulfilled" ? [x.value] : []);
  expect(saved).toHaveLength(1);
  const before = await readFile(join(saved[0]!, "report.json"));
  await expect(writeReportCatalog(input, artifacts, { root })).rejects.toThrow();
  expect(await readFile(join(saved[0]!, "report.json"))).toEqual(before);
});
