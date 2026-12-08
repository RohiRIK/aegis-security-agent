import { expect, test } from "bun:test";
import { npmSnapshot, trivyCoveredNpm, dependencyTransition } from "./npm-evidence.ts";
import { parseReportDocument } from "./document.ts";

const sha = "a".repeat(40), other = "b".repeat(40), path = "package-lock.json";
const hit = { tool: "trivy", ruleId: "CVE-2099-1234", severity: "high", file: path, packageName: "example-package", installedVersion: "1.0.0", fixedVersion: "1.0.1" };
const lock = (version: string, second?: string) => ({ lockfileVersion: 3, packages: {
  "": {}, "node_modules/example-package": { version },
  ...(second ? { "node_modules/other/node_modules/example-package": { version: second } } : {}),
} });
const document = (commitSha: string, version: string, findings: unknown[], second?: string) => parseReportDocument(JSON.stringify({
  schema: "aegis/v2", target: "/synthetic/demo", tools: [{ name: "trivy", status: "ok" }], findings,
  coverage: { mode: "full", commitSha, dirty: false },
  npmEvidence: { revision: commitSha, digest: "0".repeat(64), packages: npmSnapshot(lock(version, second)) },
}));

test("accept only the explicit npm lockfile target, not builtin or generic coverage", () => {
  expect(trivyCoveredNpm(JSON.stringify({ Results: [{ Type: "npm", Class: "lang-pkgs", Target: path }] }))).toBe(true);
  expect(trivyCoveredNpm(JSON.stringify({ Results: [{ Type: "npm", Class: "lang-pkgs", Target: `another/${path}` }] }))).toBe(false);
  expect(trivyCoveredNpm("{}")).toBe(false);
});

test("require positive exact fixed version evidence for every affected package copy", () => {
  const before = document(sha, "1.0.0", [hit]);
  const after = document(other, "1.0.1", []);
  expect(dependencyTransition(before, after).kind).toBe("Fix evidence found");
  expect(dependencyTransition(before, document(other, "1.0.1", [], "1.0.0")).kind).toBe("Inconclusive");
  expect(dependencyTransition(before, { ...after, npmEvidence: undefined }).kind).toBe("Inconclusive");
  expect(dependencyTransition(before, { ...after, degraded: ["trivy"] }).kind).toBe("Inconclusive");
  expect(dependencyTransition(before, { ...after, target: "/another/demo" }).kind).toBe("Inconclusive");
  expect(dependencyTransition(before, document(other, "1.0.0", [hit])).kind).toBe("Still present");
  expect(dependencyTransition(after, document(sha, "1.0.0", [hit])).kind).toBe("Inconclusive");
});

test("unsupported package layouts cannot yield an incomplete inventory", () => {
  expect(npmSnapshot({ lockfileVersion: 3, packages: { "": {}, "node_modules/example": { link: true } } })).toBeUndefined();
  expect(npmSnapshot({ lockfileVersion: 2, packages: {} })).toBeUndefined();
  expect(npmSnapshot(lock("not-a-version"))).toBeUndefined();
});
