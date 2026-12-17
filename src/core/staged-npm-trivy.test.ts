import { expect, test } from "bun:test";
import { parseStagedTrivy } from "./staged-npm-trivy.ts";
const packages = [{Name:"first-fixture", Version:"1.0.0"}];
const expected = [{name:"first-fixture", version:"1.0.0"}];
const report = (vulns?: unknown[], pkgs: unknown[] = packages) => ({
  SchemaVersion: 2, Results: [{ Target:"package-lock.json", Class:"lang-pkgs", Type:"npm", Packages:pkgs, Vulnerabilities:vulns }],
});
test("installed Trivy report proves the matching package inventory and normalizes findings", () => {
  const v = [{VulnerabilityID:"FIXTURE-TRIVY", PkgName:"first-fixture", InstalledVersion:"1.0.0", Severity:"HIGH", Title:"not relayed"}];
  expect(parseStagedTrivy(report(v), expected, "package-lock.json")).toEqual({
    findings:[{id:"FIXTURE-TRIVY", name:"first-fixture", version:"1.0.0", severity:"high"}], incomplete:false,
  });
});
test("missing and off-scope Trivy results never satisfy the requested coverage", () => {
  expect(() => parseStagedTrivy({SchemaVersion:2, Results:[]}, expected, "package-lock.json")).toThrow();
  expect(parseStagedTrivy(report([], []), expected, "package-lock.json").incomplete).toBe(true);
  expect(parseStagedTrivy(report([{VulnerabilityID:"FIXTURE-TRIVY", PkgName:"second-fixture", InstalledVersion:"1.0.0", Severity:"HIGH"}]),
    expected, "package-lock.json")).toEqual({findings:[], incomplete:true});
});
