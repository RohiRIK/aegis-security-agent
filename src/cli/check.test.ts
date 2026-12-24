import { afterEach, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { stagedCheck } from "./check.ts";

const repos: string[] = [];
afterEach(() => {
  for (const repo of repos.splice(0)) rmSync(repo, { recursive: true, force: true });
});

function git(repo: string, ...args: string[]) {
  const result = Bun.spawnSync(["git", "-c", "user.name=Aegis fixture", "-c", "user.email=fixture@example.invalid",
    "-c", "core.hooksPath=/dev/null", ...args], { cwd: repo });
  if (result.exitCode) throw new Error(result.stderr.toString());
}

function fixture() {
  const repo = mkdtempSync(join(tmpdir(), "aegis-check-"));
  repos.push(repo);
  git(repo, "init", "-q");
  return repo;
}

const file = "material.txt";
const clean = "safe fixture text\n";
const marker = "-----BEGIN PRIVATE KEY-----\nnot-a-real-key\n-----END PRIVATE KEY-----\n";

test("checks an initial commit and ignores an unstaged unsafe change", async () => {
  const repo = fixture();
  writeFileSync(join(repo, file), clean);
  git(repo, "add", "--", file);
  writeFileSync(join(repo, file), marker);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("passed");
  expect(result.scanned).toBe(1);
});

test("blocks staged secret-shaped content after the working copy was cleaned without exposing it", async () => {
  const repo = fixture();
  writeFileSync(join(repo, file), marker);
  git(repo, "add", "--", file);
  writeFileSync(join(repo, file), clean);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("blocked");
  expect(result.findings.some((f) => f.rule.endsWith("/private-key-block"))).toBe(true);
  expect(JSON.stringify(result)).not.toContain("not-a-real-key");
});

// Secret-shaped values are derived at run time, so none is written in this file.
const derived = (seed: string, length = 32) =>
  createHash("sha256").update(`aegis fixture ${seed}`).digest("base64url").replace(/[-_]/g, "x").slice(0, length);
const secret = derived("secret");
const password = derived("password", 14);
const hex = createHash("sha256").update("aegis fixture hex").digest("hex").slice(0, 32);
const token = "ghp_" + derived("token", 36);

async function staged(path: string, content: string) {
  const repo = fixture();
  writeFileSync(join(repo, path), content);
  git(repo, "add", "-f", "--", path);
  return stagedCheck(repo);
}

test.each([
  ["an unquoted key in .env", ".env", `STRIPE_SECRET_KEY=${secret}\n`],
  ["an exported key in .env.local", ".env.local", `export API_KEY=${hex}\n`],
  ["a quoted, prefixed key in .env", ".env", `MY_API_KEY="${secret}"\n`],
  ["a password in prod.env", "prod.env", `DB_PASSWORD=${password}\r\n`],
  ["a .env value with a comment", ".env", `AUTH_TOKEN=${secret} # example\n`],
  ["an unquoted key in YAML", "config.yaml", `service:\n  apiKey: ${secret}\n`],
  ["an unquoted password in YAML", "values.yml", `db:\n  password: ${password}\n`],
  ["a compose environment entry", "compose.yml", `environment:\n  - JWT_SECRET=${secret}\n`],
  ["a || default", "a.ts", `const t = process.env.API_TOKEN || "${secret}";\n`],
  ["a ?? default with brackets", "a.ts", `const t = process.env["API_TOKEN"] ?? '${hex}';\n`],
  ["a provider token as a default", "a.ts", `const t = process.env.GH || "${token}";\n`],
  ["a getenv default", "a.py", `t = os.getenv("API_TOKEN", "${secret}")\n`],
  ["an environ.get(...) or default", "a.py", `t = os.environ.get("DB_PASSWORD") or "${secret}"\n`],
  ["an ENV.fetch default", "a.rb", `t = ENV.fetch("API_TOKEN", "${secret}")\n`],
  ["a shell default", "a.sh", `T="\${API_TOKEN:-${secret}}"\n`],
  ["a // example comment", "a.ts", `const apiKey = "${secret}"; // example\n`],
  ["a # placeholder comment", "a.py", `api_key = "${secret}"  # placeholder, see os.environ\n`],
  ["a provider token with a comment", "a.ts", `const t = "${token}"; // sample\n`],
])("blocks %s", async (_name, path, content) => {
  const result = await staged(path, content);
  expect(result.status).toBe("blocked");
  for (const value of [secret, password, hex, token]) expect(JSON.stringify(result)).not.toContain(value);
});

test.each([
  ["placeholders in .env", ".env", "API_KEY=your-api-key-goes-here\nAUTH_TOKEN=<your-auth-token>\nDB_PASSWORD=changeme-123456\nSECRET=\n"],
  ["references in .env", ".env", "API_KEY=${OTHER_API_KEY_NAME}\nAUTH_TOKEN=$OTHER_AUTH_TOKEN\nDB_PASSWORD=$(pass show db/Password1)\nSECRET=op://Vault1/Item/credential\n"],
  ["names that only mention a secret", ".env", `TOKEN_URL=https://login.test/v1/oAuth2/token\nMAX_TOKENS=1234\nPUBLIC_API_KEY=${secret}\n`],
  ["references in YAML", "deploy.yml", "token: ${{ secrets.DEPLOY_TOKEN }}\npassword: {{ .Values.db.Password1 }}\napiKey: !vault |\nclientSecret: ENC[AES256_GCM,data:Ab12Cd34Ef56]\nsecret: my-app-tls-prod-v2\n"],
  ["labels in YAML", "de.yaml", "password: Vergessen?\nforgot_password: Contraseña:\ntoken: The 2nd value from Settings\n"],
  ["a sealed secret", "sealed.yaml", `kind: SealedSecret\nspec:\n  encryptedData:\n    password: ${secret}\n`],
  ["lookups without a literal default", "a.ts", 'const a = process.env.API_TOKEN;\nconst b = process.env.API_TOKEN || "";\nconst c = process.env.API_TOKEN ?? process.env.OTHER_TOKEN;\n'],
  ["placeholder defaults", "a.py", 'a = os.getenv("API_TOKEN", "your-token-goes-here")\nb = os.getenv("API_TOKEN", "dev-only-not-a-secret")\n'],
  ["a URL default", "a.ts", 'const u = process.env.ISSUER_TOKEN || "https://login.test/V1/token";\n'],
  ["names that say example", "a.ts", `const EXAMPLE = { apiKey: "${secret}" };\n`],
  ["a connection string to an example host", "a.ts", `const u = "postgres://user:${password}@db.example.com/app"; // local\n`],
])("passes %s", async (_name, path, content) => {
  const result = await staged(path, content);
  expect(result.findings.filter((f) => f.severity === "high" || f.severity === "critical")).toEqual([]);
  expect(result.status).toBe("passed");
});

test("a real value in an example file is reported without blocking", async () => {
  const result = await staged(".env.example", `API_KEY=${secret}\n`);
  expect(result.status).toBe("passed");
  expect(result.findings.map((f) => f.severity)).toContain("low");
});

const repeat = (n: number, line: (i: number) => string) => Array.from({ length: n }, (_, i) => line(i)).join("\n") + "\n";
const unnamed = (i: number) => `const v${i} = "${derived(`unnamed ${i}`)}";`;

test.each([
  ["low", "a.ts", repeat(9, unnamed), 4],
  ["medium", "app.py", repeat(8, () => "app.run(debug=True)"), 3],
  ["high in an example file", "app.sample.py", repeat(5, () => "app.run(debug=True)") + 'app.run(host="0.0.0.0", debug=True)\n', 1],
])("repeated %s matches pass and are counted", async (_name, path, content, omitted) => {
  const result = await staged(path, content);
  expect(result.gaps).toEqual([]);
  expect(result.status).toBe("passed");
  expect(result.findings.length).toBeGreaterThanOrEqual(5);
  expect(result.omitted).toBe(omitted);
});

test("a high match left out behind medium ones does not pass", async () => {
  const result = await staged("app.py", repeat(5, () => "app.run(debug=True)") + 'app.run(host="0.0.0.0", debug=True)\n');
  const listed = result.findings.filter((f) => f.rule.endsWith("/flask-debug-enabled"));
  expect(listed.map((f) => f.severity)).toEqual(Array(5).fill("medium"));
  expect(result.status).not.toBe("passed");
  expect(result.gaps).toEqual([{ path: "app.py", reason: "network-exposure/flask-debug-enabled matched too often to list, and a high match was left out" }]);
});

test("repeated high matches still block", async () => {
  const result = await staged(".env", repeat(8, (i) => `API_KEY=${derived(`many ${i}`)}`));
  expect(result.status).toBe("blocked");
});

test("ignores a staged deletion and an unstaged file", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "safe.txt"), clean);
  git(repo, "add", "--", "safe.txt");
  git(repo, "commit", "-qm", "baseline");
  git(repo, "rm", "--", "safe.txt");
  writeFileSync(join(repo, file), marker);
  const result = await stagedCheck(repo);
  expect(result.status).toBe("passed");
  expect(result.scanned).toBe(0);
});

test("symlink is incomplete and does not read its target", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "not-staged.txt"), marker);
  symlinkSync("not-staged.txt", join(repo, "staged.txt"));
  git(repo, "add", "--", "staged.txt");
  const result = await stagedCheck(repo);
  expect(result.status).toBe("incomplete");
  expect(result.scanned).toBe(0);
  expect(result.findings).toEqual([]);
  expect(result.gaps).toHaveLength(1);
});

test("out-of-budget text does not pass", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "too-long.txt"), "a".repeat(2001));
  git(repo, "add", "--", "too-long.txt");
  expect((await stagedCheck(repo)).status).toBe("incomplete");
});

test("staged npm metadata advertises a pack but never reports unrun checks as coverage", async () => {
  const repo = fixture();
  writeFileSync(join(repo, "package.json"), '{"name":"fixture","private":true}\n');
  git(repo, "add", "--", "package.json");
  const normal = await stagedCheck(repo);
  expect(normal.status).toBe("passed");
  expect(normal.packs).toContainEqual({ id: "npm-advisory", required: false, status: "not-run",
    scope: "staged-npm-dependency-metadata" });
  const required = await stagedCheck(repo, ["npm-advisory"]);
  expect(required.status).toBe("incomplete");
  expect(required.packs[1]?.required).toBe(true);
  expect(required.gaps).toContainEqual({ reason: "required pack npm-advisory did not run" });
});

test("a required unavailable pack remains incomplete even on an empty index", async () => {
  const repo = fixture();
  const required = await stagedCheck(repo, ["npm-advisory"]);
  expect(required.status).toBe("incomplete");
  expect(required.packs[0]?.status).toBe("complete");
});

test("npm input evidence binds to the staged lockfile, not its working-tree replacement", async () => {
  const repo = fixture();
  const path = join(repo, "package-lock.json");
  writeFileSync(path, JSON.stringify({ lockfileVersion: 3, packages: { "": {}, "node_modules/example": { version: "1.0.0" } } }));
  git(repo, "add", "--", "package-lock.json");
  const original = await stagedCheck(repo);
  expect(original.npmInputEvidence?.locks[0]).toMatchObject({ shape: "v3-root-entry", packageEntries: 1 });
  writeFileSync(path, '{"lockfileVersion": 2, "packages":{}}');
  expect((await stagedCheck(repo)).npmInputEvidence).toEqual(original.npmInputEvidence);
  git(repo, "add", "--", "package-lock.json");
  const different = await stagedCheck(repo);
  expect(different.npmInputEvidence?.stagedDiffSha256).not.toBe(original.npmInputEvidence?.stagedDiffSha256);
  expect(different.npmInputEvidence?.locks[0]).toMatchObject({ shape: "unsupported" });
  expect(different.packs[1]?.status).toBe("not-run");
});

async function npmCache(entries: unknown[], now = Date.now()) {
  const { sha256 } = await import("../core/staged-npm-evidence.ts");
  const directory = mkdtempSync(join(tmpdir(), "aegis-npm-cache-"));
  repos.push(directory);
  const payload = Buffer.from(JSON.stringify({schema: "aegis/npm-advisories-v1", entries}));
  const manifest = Buffer.from(JSON.stringify({schema: "aegis/offline-npm-cache-v1", payloadSha256: sha256(payload),
    payloadBytes: payload.length, preparedAtMs: now - 1000, expiresAtMs: now + 60_000}));
  writeFileSync(join(directory, "manifest.json"), manifest);
  writeFileSync(join(directory, "advisories.json"), payload);
  return { id: "builtin" as const, directory, pin: sha256(manifest) };
}

function npmLock(version: string, options: {alias?: string; declared?: string} = {}) {
  const name = options.alias ?? "example-fixture";
  return JSON.stringify({lockfileVersion: 3, packages: {
    "": { dependencies: {"example-fixture": options.declared ?? version} },
    "node_modules/example-fixture": { name, version, resolved: "https://registry.npmjs.org/" + name + "/-/" + name + "-" + version + ".tgz" },
  }});
}

test("built-in npm matcher blocks staged entries and ignores the unstaged replacement", async () => {
  const repo = fixture(), path = join(repo, "package-lock.json");
  const cache = await npmCache([{ id: "FIXTURE-1", name: "example-fixture", from: "1.0.0", fixed: "1.1.0", severity: "high" }]);
  writeFileSync(path, npmLock("1.0.0"));
  git(repo, "add", "package-lock.json");
  writeFileSync(path, npmLock("1.1.0"));
  const blocked = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(blocked.status).toBe("blocked");
  expect(blocked.npmEngine).toEqual({id:"builtin", manifestSha256:cache.pin});
  expect(blocked.findings).toContainEqual({path:"package-lock.json", rule:"FIXTURE-1", severity:"high",
    message:"example-fixture@1.0.0 matches the builtin offline advisory snapshot"});
  git(repo, "add", "package-lock.json");
  const fixed = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(fixed.status).toBe("passed");
  expect(fixed.packs[1]?.status).toBe("complete");
});

test("built-in npm matcher treats stale, mismatched, missing or unsupported evidence as incomplete", async () => {
  const repo = fixture();
  const cache = await npmCache([]);
  const stale = await npmCache([], Date.now() - 120_000);
  writeFileSync(join(repo, "package-lock.json"), npmLock("1.1.0"));
  git(repo, "add", "package-lock.json");
  for (const options of [stale, {...cache, pin:"f".repeat(64)}, {...cache, directory:repo}]) {
    expect((await stagedCheck(repo, ["npm-advisory"], options)).status).toBe("incomplete");
  }
  writeFileSync(join(repo, "package.json"), '{"dependencies":{"example-fixture":"2.0.0"}}');
  git(repo, "add", "package.json");
  expect((await stagedCheck(repo, ["npm-advisory"], cache)).status).toBe("incomplete");
  git(repo, "rm", "-f", "--cached", "package.json");
  writeFileSync(join(repo, "package-lock.json"), npmLock("1.1.0", {alias:"other-package"}));
  git(repo, "add", "package-lock.json");
  expect((await stagedCheck(repo, ["npm-advisory"], cache)).status).toBe("incomplete");
});

test("missing transitive npm entry cannot pass a required pack and does not downgrade independent text coverage", async () => {
  const repo = fixture();
  const cache = await npmCache([]);
  const lock = JSON.parse(npmLock("1.1.0"));
  lock.packages["node_modules/example-fixture"].dependencies = {"missing-fixture":"1.0.0"};
  writeFileSync(join(repo, "package-lock.json"), JSON.stringify(lock));
  git(repo, "add", "package-lock.json");
  const result = await stagedCheck(repo, ["npm-advisory"], cache);
  expect(result.status).toBe("incomplete");
  expect(result.packs.map((p) => p.status)).toEqual(["complete", "incomplete"]);
  expect(result.gaps).toContainEqual({path:"package-lock.json",reason:"staged npm lock has unresolved required dependency entries"});
});
