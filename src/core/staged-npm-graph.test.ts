import { expect, test } from "bun:test";
import { stagedRegistryPackages } from "./staged-npm-builtin.ts";

const make = (name: string, extra: Record<string, unknown> = {}) => ({
  version:"1.0.0",
  resolved:`https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-1.0.0.tgz`,
  ...extra,
});
const inventory = (packages: Record<string, unknown>) =>
  stagedRegistryPackages(JSON.stringify({lockfileVersion:3, packages:{"":{}, ...packages}}));
const required = {dependencies:{"leaf-fixture":"^1.0.0"}};
const owner = "node_modules/owner-fixture";
const leaf = "node_modules/leaf-fixture";

test("missing required transitive npm dependency is incomplete", () => {
  const result = inventory({[owner]:make("owner-fixture", required)});
  expect(result).toMatchObject({incomplete:true, unresolvedRequired:true});
  expect(result.packages).toEqual([{name:"owner-fixture",version:"1.0.0"}]);
});
test("a valid hoisted npm dependency satisfies the transitive edge", () => {
  expect(inventory({[owner]:make("owner-fixture",required), [leaf]:make("leaf-fixture")}).incomplete).toBe(false);
});
test("a nested installation satisfies its own consumer edge", () => {
  expect(inventory({[owner]:make("owner-fixture",required), [owner+"/"+leaf]:make("leaf-fixture")}).incomplete).toBe(false);
});
test("a dependency nested under a different package does not satisfy the edge", () => {
  const other = "node_modules/second-fixture";
  expect(inventory({[owner]:make("owner-fixture",required),[other]:make("second-fixture"),[other+"/"+leaf]:make("leaf-fixture")}).unresolvedRequired).toBe(true);
});
test("rejects orphaned and noncanonical installation slots", () => {
  expect(inventory({[owner+"/"+leaf]:make("leaf-fixture")}).unresolvedRequired).toBe(true);
  expect(inventory({["elsewhere/"+leaf]:make("leaf-fixture")}).incomplete).toBe(true);
});
test("handles multiple ancestor levels and scoped installed package names", () => {
  const scoped = owner+"/node_modules/@fixture/worker";
  expect(inventory({
    [owner]:make("owner-fixture"), [scoped]:make("@fixture/worker",required),
    [owner+"/"+leaf]:make("leaf-fixture"),
  }).incomplete).toBe(false);
});
test("uninstalled optional dependencies and optional peers are not required", () => {
  expect(inventory({[owner]:make("owner-fixture",{
    ...required, optionalDependencies:{"leaf-fixture":"1.0.0"},
    peerDependencies:{"other-fixture":"1.0.0"},peerDependenciesMeta:{"other-fixture":{optional:true}},
  })}).incomplete).toBe(false);
});
test("peer dependency must exist alongside or above the consumer", () => {
  const peerOwner = make("owner-fixture",{peerDependencies:{"leaf-fixture":"1.0.0"}});
  expect(inventory({[owner]:peerOwner,[owner+"/"+leaf]:make("leaf-fixture")}).unresolvedRequired).toBe(true);
  expect(inventory({[owner]:peerOwner,[leaf]:make("leaf-fixture")}).incomplete).toBe(false);
});
test("root dev dependencies still require a locked installation slot", () => {
  const root = {devDependencies:{"leaf-fixture":"1.0.0"}};
  expect(inventory({"":root}).unresolvedRequired).toBe(true);
  expect(inventory({"":root,[leaf]:make("leaf-fixture")}).incomplete).toBe(false);
});
