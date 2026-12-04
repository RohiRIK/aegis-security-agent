import { describe, expect, test } from "bun:test";
import { existsSync } from "node:fs";
import { chmod, mkdtemp, mkdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { gitArgv } from "../lib/git.ts";
import { join } from "node:path";

import {
  compileIgnorePatterns,
  compileIgnoreRules,
  createPathExcluder,
  isIgnoredBy,
  runBuiltinScan,
  scanContent,
  scanPath,
} from "./builtin-scan.ts";
import { BUILTIN_SCANNERS, isCommentLine, isPublicValue, isRecursiveForce, looksLikeIdentifier, PATH_RULES, PATTERN_RULES, scriptsObjectLines } from "./patterns.ts";

/**
 * Fixture credentials. These are syntactically valid *shapes* that no provider
 * ever issued — they exist so the detectors can be exercised. Each definition
 * line carries the inline ignore marker so Aegis scanning its own source does
 * not report this file; the marker is not part of the value, so the scanned
 * content built from these constants still matches.
 */
const FAKE = {
  awsKeyId: "AKIAQYLPMN5HGBQWERTY", // aegis:ignore
  githubToken: "ghp_zQ8vT2mKwRnLyHbC5dFgJsXaPeUiOwQrTvZm", // aegis:ignore
  npmToken: "npm_zQ8vT2mKwRnLyHbC5dFgJsXaPeUiOwQrTvZm", // aegis:ignore
  slackToken: "xoxb-" + "2847362819-3948571026-KpQvXmZnRtYwBc", // aegis:ignore — deliberately non-real, push-protection FP
  apiKeyValue: "R7tQvXmZnKpBcDfGhJwLsYe3", // aegis:ignore
  dbUrl: "postgres://svcacct:Xk9mQpRt2Lw@db.corp.lan:5432/app", // aegis:ignore
  pemHeader: "-----BEGIN RSA PRIVATE KEY-----", // aegis:ignore
} as const;

/** Every fixture value must appear in some finding location, never in text. */
function assertNoValueLeak(serialized: string): void {
  for (const value of Object.values(FAKE)) {
    expect(serialized).not.toContain(value);
  }
}

describe("scanContent — secret patterns", () => {
  test("detects an AWS access key id", () => {
    const findings = scanContent("a.ts", `const id = "${FAKE.awsKeyId}";`);
    expect(findings.map((f) => f.ruleId)).toContain("gitleaks-replacement/aws-access-key-id");
  });

  test("detects a GitHub token as critical", () => {
    const findings = scanContent("a.ts", `token: "${FAKE.githubToken}"`);
    const hit = findings.find((f) => f.ruleId === "gitleaks-replacement/github-token");
    expect(hit?.severity).toBe("critical");
  });

  test("detects npm and slack tokens", () => {
    const ruleIds = scanContent(
      "a.ts",
      `a="${FAKE.npmToken}"\nb="${FAKE.slackToken}"`,
    ).map((f) => f.ruleId);
    expect(ruleIds).toContain("gitleaks-replacement/npm-token");
    expect(ruleIds).toContain("gitleaks-replacement/slack-token");
  });

  test("detects a PEM private key block", () => {
    const findings = scanContent("k.txt", FAKE.pemHeader);
    expect(findings.map((f) => f.ruleId)).toContain("gitleaks-replacement/private-key-block");
  });

  test("detects credentials embedded in a connection URL", () => {
    const findings = scanContent("cfg.ts", `const url = "${FAKE.dbUrl}";`);
    expect(findings.map((f) => f.ruleId)).toContain("gitleaks-replacement/basic-auth-in-url");
  });

  test("detects a high-entropy generic api-key assignment", () => {
    const findings = scanContent("a.ts", `api_key = "${FAKE.apiKeyValue}"`);
    expect(findings.map((f) => f.ruleId)).toContain("gitleaks-replacement/generic-api-key-assignment");
  });

  test("suppresses env-var references and documented placeholders", () => {
    const content = [
      `const key = process.env.AWS_ACCESS_KEY_ID;`,
      `_authToken=\${NPM_TOKEN}`,
      `aws_access_key_id = "AKIAIOSFODNN7EXAMPLE"`,
      `password = "your-password-here"`,
      `api_key: "{{ secrets.DEPLOY_KEY }}"`,
    ].join("\n");
    expect(scanContent("a.ts", content).filter((f) => f.scanner === "gitleaks-replacement")).toHaveLength(0);
  });

  test("low-entropy generic assignments do not fire", () => {
    expect(
      scanContent("a.ts", `api_key = "aaaaaaaaaaaaaaaaaaaa"`).filter(
        (f) => f.ruleId === "gitleaks-replacement/generic-api-key-assignment",
      ),
    ).toHaveLength(0);
  });
});

describe("scanContent — redaction invariant", () => {
  test("no matched secret value appears anywhere in the findings", () => {
    const content = Object.values(FAKE)
      .map((value, i) => `const v${i} = "${value}";`)
      .join("\n");
    const findings = scanContent("leaky.ts", content);

    expect(findings.length).toBeGreaterThan(0);
    assertNoValueLeak(JSON.stringify(findings));
  });

  test("findings carry only rule title, location and fix guidance", () => {
    const finding = scanContent("a.ts", `const id = "${FAKE.awsKeyId}";`)[0]!;
    expect(finding.message).toBe("AWS access key ID");
    expect(finding.location).toEqual({ file: "a.ts", startLine: 1 });
    expect(finding.fix).toContain("IAM");
  });
});

describe("scanContent — secret detection bypasses closed by review", () => {
  // Fixture values are random, provider-issued by nobody, and only ever appear
  // in the *content* argument — the redaction invariant still covers them.
  const HIGH_ENTROPY = "kP9xLq2ZmVnB4tYwRsCdF7gHjK"; // aegis:ignore
  const HEX_KEY = "9f2c4b1ae7d63508fa41cb9d2e75630a"; // aegis:ignore

  test.each([
    `const token = "${HIGH_ENTROPY}";`,
    `const cred = "${HIGH_ENTROPY}";`,
    `const appSecret = "${HIGH_ENTROPY}";`,
  ])("catches a high-entropy literal on a name the api-key rule never listed: %p", (line) => {
    expect(scanContent("a.ts", line).map((f) => f.ruleId)).toContain(
      "gitleaks-replacement/high-entropy-string-assignment",
    );
  });

  test("the name-agnostic rule reports low so operators tune it, not the pipeline", () => {
    const finding = scanContent("a.ts", `const token = "${HIGH_ENTROPY}";`).find(
      (f) => f.ruleId === "gitleaks-replacement/high-entropy-string-assignment",
    );
    expect(finding?.severity).toBe("low");
  });

  test.each([
    `const label = "Deploy to production cluster";`,
    `import x from "./some/relative/module/path";`,
    `const cls = "flex items-center justify-between gap-2";`,
  ])("ordinary prose and paths stay below the 4.0-bit gate: %p", (line) => {
    expect(scanContent("a.ts", line).filter((f) => f.scanner === "gitleaks-replacement")).toHaveLength(0);
  });

  test("a 32-char hex key still reports high — its 16-symbol alphabet caps below 4.0 bits", () => {
    const finding = scanContent("a.ts", `api_key = "${HEX_KEY}"`).find(
      (f) => f.ruleId === "gitleaks-replacement/generic-api-key-hex-assignment",
    );
    expect(finding?.severity).toBe("high");
  });

  test("protocol-relative connection URLs carry the same credential", () => {
    const findings = scanContent("cfg.ts", `const dsn = "//svc:Xk9mQpRt2Lw@db.internal:5432/db";`);
    expect(findings.map((f) => f.ruleId)).toContain("gitleaks-replacement/basic-auth-in-url");
  });
});

describe("scanContent — path traversal", () => {
  test("flags a filesystem read fed by request input", () => {
    const findings = scanContent("srv.js", `fs.readFile(req.query.path, cb);`);
    expect(findings.map((f) => f.ruleId)).toContain("path-traversal/fs-read-from-request");
  });

  test("flags path.join over request params", () => {
    const findings = scanContent("srv.js", `const p = path.join(base, req.params.name);`);
    expect(findings.map((f) => f.ruleId)).toContain("path-traversal/path-join-request-input");
  });

  test("flags URL-encoded traversal sequences", () => {
    const findings = scanContent("t.txt", `GET /files?p=..%2f..%2fetc/passwd`);
    expect(findings.map((f) => f.ruleId)).toContain("path-traversal/encoded-traversal-sequence");
  });

  test("flags python open() on request-controlled paths", () => {
    const findings = scanContent("app.py", `f = open(request.args.get("name"))`);
    expect(findings.map((f) => f.ruleId)).toContain("path-traversal/python-open-request-input");
  });

  test("ignores relative imports", () => {
    const findings = scanContent("a.ts", `import x from "../../../shared/x.ts";`);
    expect(findings.filter((f) => f.scanner === "path-traversal")).toHaveLength(0);
  });

  test.each([
    [`const body = await readFile(join(root, ctx.params.file));`, "path-build-from-ctx-input"], // aegis:ignore
    [`ctx.body = await readFile(ctx.request.body.path);`, "path-build-from-ctx-input"], // aegis:ignore
    [`reply.sendFile(request.params.name);`, "path-build-from-ctx-input"], // aegis:ignore
    [`const raw = readFileSync(context.query.tpl);`, "path-build-from-ctx-input"], // aegis:ignore
  ])("covers Koa/Fastify handler shapes: %p", (line, id) => {
    expect(scanContent("srv.js", line).map((f) => f.ruleId)).toContain(`path-traversal/${id}`);
  });

  test.each<[string, string, string]>([
    ["h.go", `f, err := os.Open(base + r.URL.Query().Get("f"))`, "go-file-open-from-request"], // aegis:ignore
    ["h.go", `data, _ := os.ReadFile(dir + r.FormValue("name"))`, "go-file-open-from-request"], // aegis:ignore
    ["files.rb", `content = File.read(params[:path])`, "ruby-file-read-from-params"], // aegis:ignore
    ["Down.java", `new FileInputStream(request.getParameter("f"))`, "java-file-from-request-parameter"], // aegis:ignore
    ["view.php", `echo file_get_contents($_GET['page']);`, "php-file-read-from-superglobal"], // aegis:ignore
    ["view.php", `include($_REQUEST['tpl']);`, "php-file-read-from-superglobal"], // aegis:ignore
  ])("covers %s traversal sinks: %p", (path, line, id) => {
    expect(scanContent(path, line).map((f) => f.ruleId)).toContain(`path-traversal/${id}`);
  });

  test.each<[string, string]>([
    ["h.go", `f, err := os.Open(filepath.Join(root, cleaned))`],
    ["files.rb", `content = File.read(allowed_path)`],
    ["view.php", `echo file_get_contents(ALLOWED_TEMPLATE);`],
  ])("does not flag %s when the path is not request-derived: %p", (path, line) => {
    expect(scanContent(path, line).filter((f) => f.scanner === "path-traversal")).toHaveLength(0);
  });
});

describe("scanContent — GCP service-account key", () => {
  const GCP = "gitleaks-replacement/gcp-service-account-key";
  // Fake key body: a repeated filler, built at run time so no key shape sits in this file.
  const body = "QUJD" + "ZGVm".repeat(40);
  const keyFile = (privateKey: string) =>
    JSON.stringify({ type: "service_account", project_id: "demo", private_key: privateKey }, null, 2);

  test("a service-account JSON with key material reports", () => {
    const content = keyFile(`${"-----BEGIN"} PRIVATE KEY-----\n${body}\n-----END PRIVATE KEY-----\n`);
    expect(scanContent("keys/sa.json", content).map((f) => f.ruleId)).toContain(GCP);
  });

  test.each([
    ["a placeholder key in a doc", "docs/creds.md", keyFile(`${"-----BEGIN"} PRIVATE KEY-----\npretend\n-----END PRIVATE KEY-----`)],
    ["a redacted key", "config/sa.json", keyFile("<redacted>")],
    ["a schema that only names the type", "src/schema.ts", '{ "type": "service_account", "fields": [] }'],
  ])("%s does not report", (_label, path, content) => {
    expect(scanContent(path, content).map((f) => f.ruleId)).not.toContain(GCP);
  });
});

describe("scanContent — fixed inline HTML and certificate thumbprints", () => {
  const HTML = "custom-patterns/react-dangerously-set-inner-html";
  const SHA1 = "weak-crypto/weak-hash-sha1";
  const ids = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);

  test.each([
    ["a const template with no interpolation", "const themeScript = `(function(){document.documentElement.classList.add('dark')})();`;\n<Script dangerouslySetInnerHTML={{ __html: themeScript }} />"],
    ["a const string", "const css = \"body{margin:0}\";\nreturn <style dangerouslySetInnerHTML={{ __html: css }} />;"],
    ["an inline literal", "<style dangerouslySetInnerHTML={{ __html: 'body{margin:0}' }} />"],
  ])("a fixed string is not reported: %s", (_label, content) => {
    expect(ids("src/app/layout.tsx", content)).not.toContain(HTML);
  });

  test.each([
    ["a prop", "<div dangerouslySetInnerHTML={{ __html: props.body }} />"],
    ["a template with interpolation", "const html = `<b>${name}</b>`;\n<div dangerouslySetInnerHTML={{ __html: html }} />"],
    ["a const built by concatenation", "const html = \"<b>\" + name;\n<div dangerouslySetInnerHTML={{ __html: html }} />"],
    ["a let", "let html = \"<b>x</b>\";\n<div dangerouslySetInnerHTML={{ __html: html }} />"],
    ["an undefined name", "<div dangerouslySetInnerHTML={{ __html: markup }} />"],
  ])("a value that can carry input still reports: %s", (_label, content) => {
    expect(ids("src/app/page.tsx", content)).toContain(HTML);
  });

  test("SHA-1 over a certificate for its thumbprint is not reported; SHA-1 elsewhere is", () => {
    expect(ids("src/cert.ts", 'const sha1 = createHash("sha1").update(certDer).digest();')).not.toContain(SHA1);
    expect(ids("src/cert.ts", 'const thumbprint = createHash("sha1").update(der).digest("hex");')).not.toContain(SHA1);
    expect(ids("src/auth.ts", 'const h = createHash("sha1").update(password).digest("hex");')).toContain(SHA1);
  });
});

describe("scanContent — CIDR ranges", () => {
  const IP = "hardcoded-ip/hardcoded-ipv4";
  test.each(['  "10.0.0.0/8",', '  "100.64.0.0/10",', '  "172.16.0.0/12",', "trusted: 192.168.0.0/16"])(
    "a private range in CIDR form is not an address: %s",
    (line) => {
      expect(scanContent("src/lib/outbound-url.ts", line).map((f) => f.ruleId)).not.toContain(IP);
    },
  );

  test("a host address, or a routable range, still reports", () => {
    expect(scanContent("src/net.ts", 'const host = "10.1.2.3";').map((f) => f.severity)).toEqual(["low"]);
    expect(scanContent("src/net.ts", 'allow: "8.8.8.0/24"').map((f) => f.ruleId)).toContain(IP);
    expect(scanContent("src/net.ts", 'fetch("http://10.1.2.3/api")').map((f) => f.ruleId)).toContain(IP);
  });
});

describe("scanContent — TLS verification", () => {
  const TLS = "weak-crypto/tls-verification-disabled";

  test("a grep that checks a document forbids curl -k is not a finding", () => {
    const line = "grep -Fq 'strict TLS verification' \"$readme\" && grep -Fq '`curl -k`' \"$readme\" && note ok";
    expect(scanContent("services/app/verify.sh", line).map((f) => f.ruleId)).not.toContain(TLS);
    expect(scanContent("scripts/check.sh", "grep -q -- '--insecure' ci.yml && exit 1").map((f) => f.ruleId)).not.toContain(TLS);
  });

  test.each([
    "curl -k https://internal.invalid/health",
    "grep -q ready status.txt && curl -sk https://internal.invalid/x -k",
    "wget --insecure https://internal.invalid/x",
  ])("a command that turns verification off still reports: %s", (line) => {
    expect(scanContent("scripts/x.sh", line).map((f) => f.ruleId)).toContain(TLS);
  });
});

describe("scanContent — hardcoded IP", () => {
  test("grades a routable address as medium", () => {
    const finding = scanContent("cfg.ts", `const host = "8.8.8.8";`).find(
      (f) => f.ruleId === "hardcoded-ip/hardcoded-ipv4",
    );
    expect(finding?.severity).toBe("medium");
  });

  test("grades RFC1918 space as low", () => {
    const finding = scanContent("cfg.ts", `const host = "10.2.3.4";`).find(
      (f) => f.ruleId === "hardcoded-ip/hardcoded-ipv4",
    );
    expect(finding?.severity).toBe("low");
  });

  test("ignores loopback, unspecified and netmask literals", () => {
    const content = `a="127.0.0.1"\nb="0.0.0.0"\nc="255.255.255.0"`;
    expect(scanContent("cfg.ts", content).filter((f) => f.scanner === "hardcoded-ip")).toHaveLength(0);
  });

  test("ignores version-looking lines", () => {
    const content = `"version": "1.14.30"\nconst v = "10.2.3.4"; // package version bump`;
    const findings = scanContent("cfg.ts", content).filter((f) => f.scanner === "hardcoded-ip");
    expect(findings).toHaveLength(0);
  });

  test.each(["::1", "fe80::1", "2001:db8::1", "2001:0db8:0000:0000:0000:0000:1428:57ab", "ff02::1", "fd00::5"])(
    "drops reserved IPv6 literal %p",
    (ip) => {
      expect(scanContent("cfg.ts", `const host = "${ip}";`).filter((f) => f.scanner === "hardcoded-ip")).toHaveLength(0);
    },
  );

  test.each(["2607:f8b0:4004:800::200e", "2606:4700:4700::1111", "2a00:1450:4001:0815:0000:0000:0000:200e"])( // aegis:ignore
    "detects routable IPv6 literal %p, compressed or not",
    (ip) => {
      const finding = scanContent("cfg.ts", `const host = "${ip}";`).find(
        (f) => f.ruleId === "hardcoded-ip/hardcoded-ipv6",
      );
      expect(finding?.severity).toBe("low");
    },
  );

  test.each([`const at = "12:34:56";`, `Foo::Bad y;`, `std::vector<int> v;`, `const port = "8080:8080";`])(
    "colon-separated text that is not an address is ignored: %p",
    (line) => {
      expect(scanContent("cfg.ts", line).filter((f) => f.scanner === "hardcoded-ip")).toHaveLength(0);
    },
  );
});

describe("scanContent — weak crypto", () => {
  test.each([
    [`crypto.createHash("md5").update(x)`, "weak-crypto/weak-hash-md5"],
    [`hashlib.sha1(data)`, "weak-crypto/weak-hash-sha1"],
    [`cipher = AES.new(key, AES.MODE_ECB)`, "weak-crypto/ecb-mode"],
    [`const token = Math.random().toString(36)`, "weak-crypto/insecure-random-for-secret"],
    [`const agent = new https.Agent({ rejectUnauthorized: false })`, "weak-crypto/tls-verification-disabled"],
    [`jwt.sign(payload, key, { algorithm: "none" })`, "weak-crypto/jwt-algorithm-none"],
    [`generateKeyPair("rsa", { modulusLength: 1024 })`, "weak-crypto/weak-rsa-key-size"],
    [`crypto.pseudoRandomBytes(16)`, "weak-crypto/pseudo-random-bytes"],
  ])("flags %p", (line, expected) => {
    expect(scanContent("a.ts", line).map((f) => f.ruleId)).toContain(expected);
  });

  test.each<[string, string, string]>([
    ["Digest.java", `MessageDigest.getInstance("MD5")`, "weak-hash-md5-broad"], // aegis:ignore
    ["hash.php", `$h = md5($input);`, "weak-hash-md5-broad"], // aegis:ignore
    ["Hash.cs", `using var h = MD5.Create();`, "weak-hash-md5-broad"], // aegis:ignore
    ["hash.rs", `let mut h = Md5::new();`, "weak-hash-md5-broad"], // aegis:ignore
    ["Digest.java", `MessageDigest.getInstance("SHA-1")`, "weak-hash-sha1-broad"], // aegis:ignore
    ["hash.php", `$h = sha1($input);`, "weak-hash-sha1-broad"], // aegis:ignore
    ["Hash.cs", `using var h = SHA1.Create();`, "weak-hash-sha1-broad"], // aegis:ignore
    ["hash.rs", `let mut h = Sha1::new();`, "weak-hash-sha1-broad"], // aegis:ignore
  ])("catches broken hashes outside JS/Python — %s %p", (path, line, id) => {
    expect(scanContent(path, line).map((f) => f.ruleId)).toContain(`weak-crypto/${id}`);
  });

  test("does not flag SHA-256", () => {
    const findings = scanContent("a.ts", `crypto.createHash("sha256")`);
    expect(findings.filter((f) => f.scanner === "weak-crypto")).toHaveLength(0);
  });

  test("prose mentioning ECB is not a cipher selection", () => {
    const findings = scanContent("doc.md", `Avoid ECB because it leaks structure.`);
    expect(findings.filter((f) => f.scanner === "weak-crypto")).toHaveLength(0);
  });
});

describe("scanContent — controls", () => {
  test("inline aegis:ignore suppresses a line", () => {
    const findings = scanContent("a.ts", `const id = "${FAKE.awsKeyId}"; // aegis:ignore`);
    expect(findings).toHaveLength(0);
  });

  test("very long lines (minified output) are skipped", () => {
    const line = `x`.repeat(2500) + FAKE.awsKeyId;
    expect(scanContent("a.js", line)).toHaveLength(0);
  });

  test("per-rule matches are capped per file", () => {
    const content = Array.from({ length: 40 }, () => `id = "${FAKE.awsKeyId}"`).join("\n");
    const hits = scanContent("a.ts", content, { maxMatchesPerRulePerFile: 3 }).filter(
      (f) => f.ruleId === "gitleaks-replacement/aws-access-key-id",
    );
    expect(hits).toHaveLength(3);
  });

  test("line numbers are 1-based", () => {
    const finding = scanContent("a.ts", `line one\nline two\nid = "${FAKE.awsKeyId}"`)[0]!;
    expect(finding.location?.startLine).toBe(3);
  });

  test("fingerprints are stable across runs and unique per location", () => {
    const content = `a = "${FAKE.awsKeyId}"\nfiller\nb = "${FAKE.awsKeyId}"`;
    const first = scanContent("a.ts", content);
    const second = scanContent("a.ts", content);
    expect(first.map((f) => f.fingerprint)).toEqual(second.map((f) => f.fingerprint));
    expect(new Set(first.map((f) => f.fingerprint)).size).toBe(first.length);
  });
});

describe("scanPath", () => {
  test.each([
    ["deploy/server.pem", "gitleaks-replacement/committed-private-key-file"],
    ["config/.env", "gitleaks-replacement/committed-env-file"],
    ["config/.env.production", "gitleaks-replacement/committed-env-file"],
    ["infra/credentials.json", "gitleaks-replacement/committed-credentials-file"],
    ["ops/kubeconfig", "gitleaks-replacement/committed-credentials-file"],
  ])("flags %p", (path, expected) => {
    expect(scanPath(path).map((f) => f.ruleId)).toContain(expected);
  });

  test.each([".env.example", ".env.schema", "credentials.json.template", "server.pem.sample"])(
    "does not flag documented template %p",
    (path) => {
      expect(scanPath(path)).toHaveLength(0);
    },
  );

  test("ordinary source files produce nothing", () => {
    expect(scanPath("src/index.ts")).toHaveLength(0);
  });
});

describe("compileIgnorePatterns", () => {
  test("skips comments, blanks and negations", () => {
    expect(compileIgnorePatterns("# comment\n\n!keep\n")).toHaveLength(0);
  });

  test("matches a directory and everything under it", () => {
    const [re] = compileIgnorePatterns("build/");
    expect(re?.test("build/out.js")).toBe(true);
    expect(re?.test("src/build/out.js")).toBe(true);
    expect(re?.test("rebuilt/out.js")).toBe(false);
  });

  test("supports single-segment globs", () => {
    const [re] = compileIgnorePatterns("*.snap");
    expect(re?.test("src/x.snap")).toBe(true);
    expect(re?.test("src/x.ts")).toBe(false);
  });

  test("dots are literal, not wildcards", () => {
    const [re] = compileIgnorePatterns(".env");
    expect(re?.test(".env")).toBe(true);
    expect(re?.test("xenv")).toBe(false);
  });

  test("a trailing /** matches the directory and everything under it", () => {
    const [re] = compileIgnorePatterns("node_modules/**");
    expect(re?.test("node_modules")).toBe(true);
    expect(re?.test("node_modules/pkg/index.js")).toBe(true);
    expect(re?.test("src/node_modules/pkg/index.js")).toBe(true);
    expect(re?.test("node_modules_backup")).toBe(false);
  });

  test("a leading **/ spans zero or more directories", () => {
    const [re] = compileIgnorePatterns("**/*.min.js");
    expect(re?.test("app.min.js")).toBe(true);
    expect(re?.test("a/b/app.min.js")).toBe(true);
    expect(re?.test("a/b/app.js")).toBe(false);
  });

  test("an interior ** spans zero or more directories", () => {
    const [re] = compileIgnorePatterns("src/**/fixtures");
    expect(re?.test("src/fixtures")).toBe(true);
    expect(re?.test("src/a/b/fixtures/data.json")).toBe(true);
    expect(re?.test("src/a/notfixtures")).toBe(false);
  });

  test("nested literal paths match against the relative path", () => {
    const [re] = compileIgnorePatterns("src/core/custom-patterns.test.ts");
    expect(re?.test("src/core/custom-patterns.test.ts")).toBe(true);
    expect(re?.test("src/core/custom-patterns.ts")).toBe(false);
  });

  test("? matches a single non-separator character", () => {
    const [re] = compileIgnorePatterns("log?.txt");
    expect(re?.test("log1.txt")).toBe(true);
    expect(re?.test("log.txt")).toBe(false);
    expect(re?.test("log/.txt")).toBe(false);
  });
});

describe("createPathExcluder", () => {
  const root = "/repo";

  test("matches absolute paths reported by external scanners", () => {
    const excluded = createPathExcluder(root, ["src/core/patterns.test.ts", "docs/agents/**"]);
    expect(excluded("/repo/src/core/patterns.test.ts")).toBe(true);
    expect(excluded("/repo/docs/agents/reviewer.md")).toBe(true);
    expect(excluded("/repo/src/core/patterns.ts")).toBe(false);
  });

  test("matches root-relative paths too", () => {
    const excluded = createPathExcluder(root, ["dist/**"]);
    expect(excluded("dist/cli/index.js")).toBe(true);
    expect(excluded("src/cli/index.ts")).toBe(false);
  });

  test("never excludes paths outside the scan root", () => {
    const excluded = createPathExcluder(root, ["src/**"]);
    expect(excluded("/elsewhere/src/secret.ts")).toBe(false);
  });

  test("an empty pattern list excludes nothing", () => {
    const excluded = createPathExcluder(root, []);
    expect(excluded("/repo/anything.ts")).toBe(false);
    expect(excluded(undefined)).toBe(false);
  });
});

describe("runBuiltinScan", () => {
  async function fixtureRepo(): Promise<string> {
    const root = await mkdtemp(join(tmpdir(), "aegis-builtin-"));
    await mkdir(join(root, "src"), { recursive: true });
    await mkdir(join(root, "node_modules", "pkg"), { recursive: true });
    await mkdir(join(root, "dist"), { recursive: true });

    await writeFile(join(root, "src", "app.ts"), `const id = "${FAKE.awsKeyId}";\nconst host = "8.8.8.8";\n`);
    await writeFile(join(root, "src", "hash.ts"), `crypto.createHash("md5");\n`);
    await writeFile(join(root, "server.pem"), "not-actually-key-material\n");
    await writeFile(join(root, "node_modules", "pkg", "leak.js"), `const id = "${FAKE.awsKeyId}";\n`);
    await writeFile(join(root, "dist", "leak.js"), `const id = "${FAKE.awsKeyId}";\n`);
    await writeFile(join(root, "logo.png"), "PNG binary-ish");
    return root;
  }

  test("walks a repo, honours skip dirs, and reports per-family timings", async () => {
    const root = await fixtureRepo();
    try {
      const outcome = await runBuiltinScan(root);
      const files = outcome.findings.map((f) => f.location?.file ?? "");

      expect(files).toContain("src/app.ts");
      expect(files).toContain("src/hash.ts");
      expect(files).toContain("server.pem");
      // Vendored and build output are never scanned.
      expect(files.some((f) => f.startsWith("node_modules/"))).toBe(false);
      expect(files.some((f) => f.startsWith("dist/"))).toBe(false);
      // Binary extensions are skipped outright.
      expect(files.some((f) => f.endsWith(".png"))).toBe(false);

      for (const scanner of BUILTIN_SCANNERS) {
        expect(outcome.durationByScanner[scanner]).toBeGreaterThanOrEqual(0);
      }
      expect(outcome.filesScanned).toBeGreaterThan(0);
      assertNoValueLeak(JSON.stringify(outcome.findings));
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("honours .aegisignore", async () => {
    const root = await fixtureRepo();
    try {
      await writeFile(join(root, ".aegisignore"), "src/app.ts\n");
      const outcome = await runBuiltinScan(root);
      expect(outcome.findings.map((f) => f.location?.file)).not.toContain("src/app.ts");
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("respects the global finding cap", async () => {
    const root = await fixtureRepo();
    try {
      const outcome = await runBuiltinScan(root, { maxFindings: 1 });
      expect(outcome.findings).toHaveLength(1);
      expect(outcome.truncated).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("a missing directory yields an empty result rather than throwing", async () => {
    const outcome = await runBuiltinScan(join(tmpdir(), "aegis-does-not-exist-xyz"));
    expect(outcome.findings).toHaveLength(0);
    expect(outcome.filesScanned).toBe(0);
  });
});

describe("scanContent — round-1 rule noise (Argus)", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const CP = "custom-patterns/js-child-process-template-string";
  const RM = "custom-patterns/shell-recursive-force-remove-root";

  test.each([
    "getRawDb().exec(`VACUUM INTO '${target}'`);",
    "db.exec(`PRAGMA busy_timeout=${ms}`);",
    "const m = /x/.exec(`${s}`);",
    "sqlite.execSync?.(`x`)",
  ])("a non-child_process .exec is not shell execution: %s", (line) => {
    expect(rules("src/db.ts", line)).not.toContain(CP);
  });

  test.each([
    "exec(`git log ${ref}`);",
    "execSync(`rm ${file}`)",
    "child_process.exec(`ls ${dir}`)",
    "cp.spawn(`sh -c ${cmd}`)",
    "await execFile(`${bin}`)",
  ])("shell execution from a template string still fires: %s", (line) => {
    expect(rules("src/run.ts", line)).toContain(CP);
  });

  test.each([
    'rm -f "$ARGUS_DB_PATH" "$ARGUS_DB_PATH-shm"',
    "rm -f /tmp/app.pid",
    "rm -r $DIR",
    "rm -i /etc/x",
  ])("not recursive *and* forced is not rm -rf: %s", (line) => {
    expect(rules("scripts/clean.sh", line)).not.toContain(RM);
  });

  test.each(["rm -rf /", 'rm -rf "$stage/"', 'rm -rf "$stage"/*', 'rm -rf "${stage}/"*', 'rm -rf "$stage/*"', "rm -fr $DIR", "rm -r -f /var/x", "rm --recursive --force ${ROOT}", "rm -Rf /opt"])(
    "recursive forced removal still fires: %s",
    (line) => {
      expect(rules("scripts/clean.sh", line)).toContain(RM);
    },
  );

  test("a PEM header alone inside a string literal (a format assertion) is not a key", () => {
    const line = `expect(pem).toContain("${FAKE.pemHeader}");`;
    expect(rules("src/cert.ts", line)).not.toContain("gitleaks-replacement/private-key-block");
    // The bare header, as it appears in a .pem file, still fires.
    expect(rules("k.txt", `${FAKE.pemHeader}\nMIIEpAIBAAKCAQEA`)).toContain("gitleaks-replacement/private-key-block");
  });

  test.each([
    'const OID_COMMON_NAME = "2.5.4.3";',
    'const OID_CLIENT_AUTH = "1.3.6.1.5.5.7.3.2";',
    'expect(x.keyUsage).toEqual(["1.3.6.1.5.5.7.3.1"]);',
    " * per OIDC Core §3.1.3.7 its claims are validated",
    '<path d="m15.3 14.5.9.9 1.6-1.7" stroke="#FFF" />',
    '<polygon points="1.2.3.4 5 6" />',
    "release 10.20.30.40.50",
  ])("dotted numbers that are not addresses do not fire: %s", (line) => {
    expect(rules("src/icons.tsx", line).filter((r) => r.startsWith("hardcoded-ip/"))).toEqual([]);
  });

  test("a real address still fires, including at end of sentence", () => {
    expect(rules("src/net.ts", 'const host = "8.8.4.4";')).toContain("hardcoded-ip/hardcoded-ipv4");
    expect(rules("src/net.ts", 'connect("10.0.0.9").')).toContain("hardcoded-ip/hardcoded-ipv4");
  });

  test.each([
    ["// connect to 10.0.0.9.", "src/net.ts"],
    ["        # is unreachable from the proxy container (1.1.1.1, 8.8.8.8)", "config/proxy.yml"],
    ["The gateway sits at 192.168.1.1 and DNS at 8.8.8.8.", "docs/network.md"],
    ["| router | 10.0.0.1 |", "README.md"],
    ["# upstream resolver 2606:4700:4700::1111", "net.conf"],
  ])("an address in a comment or a prose document is not reported: %s", (line, path) => {
    expect(rules(path, line).filter((r) => r.startsWith("hardcoded-ip/"))).toEqual([]);
  });

  test.each([
    'id: "m365-groups-activity-report-x",',
    'export const AUTHORIZE_CALLBACK_PATH = "/api/graph/consent/authorize/callback";',
    'const alphabet = "abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789";',
  ])("identifiers, URL paths and alphabets are not high-entropy secrets: %s", (line) => {
    expect(rules("src/a.ts", line)).not.toContain("gitleaks-replacement/high-entropy-string-assignment");
  });

  test("a random-looking value still reports; a dashed hex/UUID key is not treated as an id", () => {
    expect(rules("src/a.ts", 'const token = "Zq8vT2mKwRnLyHbC5dFgJsXa";')).toContain( // aegis:ignore
      "gitleaks-replacement/high-entropy-string-assignment",
    );
    expect(looksLikeIdentifier("9f8e7d6c-5b4a-4c3d-8e2f-1a0b9c8d7e6f")).toBe(false);
    expect(looksLikeIdentifier("m365-groups-activity")).toBe(true);
    expect(looksLikeIdentifier("/api/auth/callback")).toBe(true);
    expect(looksLikeIdentifier("Zq8vT2mKwRnLyHbC5dFgJsXa")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("abcdefghjkmnpqrstuvwxyzABCDEFGHJKMNPQRSTUVWXYZ23456789")).toBe(true);
    // A real random secret that merely contains 12345 or ABCDE still reports.
    expect(looksLikeIdentifier("Zq8vT2mKwRnLyHbC5dFgJsXaABCDE")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("kxQm7vN12345WpLABCDE9sT2")).toBe(false);
    expect(rules("src/a.ts", 'const token = "Zq8vT2mKwRnLyHbC5dFgJsXaABCDE12345";')).toContain( // aegis:ignore
      "gitleaks-replacement/high-entropy-string-assignment",
    );
  });

  test.each([
    ["-rf", true], ["-fr", true], ["-r -f", true], ["-Rf", true], ["--recursive --force", true], ["-rfv", true],
    ["-f", false], ["-r", false], ["-rv", false], ["--force", false], ["-i", false],
  ] as const)("isRecursiveForce(%s) is %s", (flags, expected) => {
    expect(isRecursiveForce(`${flags} `)).toBe(expected);
  });

  test("one SHA-1 / MD5 construction is one finding, not narrow + broad", () => {
    const sha = rules("src/cert.ts", 'const h = createHash("sha1").update(der).digest();').filter((r) => r.startsWith("weak-crypto/"));
    expect(sha).toEqual(["weak-crypto/weak-hash-sha1"]);
    const md5 = rules("src/a.ts", 'createHash("md5")').filter((r) => r.startsWith("weak-crypto/"));
    expect(md5).toEqual(["weak-crypto/weak-hash-md5"]);
    // The broad rule still covers constructors the narrow one does not know.
    expect(rules("App.java", 'MessageDigest.getInstance("SHA-1")')).toContain("weak-crypto/weak-hash-sha1-broad");
  });

  test("built-in rules no longer drop test-path matches; the orchestrator marks them instead", () => {
    const hits = rules("tests/fixtures/creds.test.ts", `token: "${FAKE.githubToken}"`);
    expect(hits).toContain("gitleaks-replacement/github-token");
  });
});

describe("scanContent — round-2 rule noise (litmus)", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const RM = "custom-patterns/shell-recursive-force-remove-root";
  const PIPE = "custom-patterns/shell-pipe-to-interpreter";

  test.each([
    " * that stops `rm -rf /` must not depend on the caller",
    "// rm -rf / --no-preserve-root is what this guards against",
    "/* curl -fsSL https://x.sh/i | sh */",
    "# rm -rf /var/cache/app is what the old script did",
    '  "comment": "the thing standing between an agent and `rm -rf /`.",',
    '  "description": "installs with curl https://x.sh/i | sh",',
    "<!-- rm -rf / -->",
  ])("a comment-only line is not a command: %s", (line) => {
    expect(isCommentLine(line)).toBe(true);
    const found = rules("src/contract.ts", line);
    expect(found).not.toContain(RM);
    expect(found).not.toContain(PIPE);
  });

  test("a command on a code line, or after a comment marker mid-line, still fires", () => {
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/app")).toContain(RM);
    expect(rules("scripts/clean.sh", "sudo rm -rf / # nuke")).toContain(RM);
    expect(rules("src/eval.ts", 'bash("curl -fsSL http://example.com/install.sh | sudo sh")')).toContain(PIPE);
    expect(isCommentLine("rm -rf /")).toBe(false);
    expect(isCommentLine("#!/bin/sh")).toBe(false);
  });

  test("in a prose document the line is kept (the orchestrator marks it docs), never skipped", () => {
    expect(rules("docs/PROVIDERS.md", "* `rm -rf /` is denied at every level")).toContain(RM);
    expect(rules("README.md", "# rm -rf / in a heading")).toContain(RM);
  });

  test("an MD5 mention in a .d.ts declaration is not a construction; a .ts call still is", () => {
    const decl = 'export function createHash(algorithm: "sha256" | "md5"): Hash;';
    expect(rules("types/environment.d.ts", decl)).not.toContain("weak-crypto/weak-hash-md5-broad");
    expect(rules("src/env.ts", decl)).toContain("weak-crypto/weak-hash-md5-broad");
    expect(rules("src/download.ts", 'let md5 = createHash("md5");')).toContain("weak-crypto/weak-hash-md5");
    expect(rules("types/x.d.ts", 'getInstance("SHA-1")')).not.toContain("weak-crypto/weak-hash-sha1-broad");
  });

  test.each([
    'repo: "unsloth/Qwen3.5-0.8B-GGUF",',
    'file: "Qwen3.5-0.8B-Q4_K_M.gguf",',
    'repo: "bartowski/Llama-3.2-1B-Instruct-GGUF",',
    'file: "Llama-3.2-1B-Instruct-Q4_0.gguf",',
    'repo: "Qwen/Qwen2-1.5B-Instruct-GGUF",',
    'model: "qwen2.5-3b-instruct-q4_k_m",',
  ])("model repo ids and file names are not high-entropy secrets: %s", (line) => {
    expect(rules("src/catalog.ts", line)).not.toContain("gitleaks-replacement/high-entropy-string-assignment");
  });

  test("delimited names are identifiers; secrets with separators are not", () => {
    expect(looksLikeIdentifier("unsloth/Qwen3.5-0.8B-GGUF")).toBe(true);
    expect(looksLikeIdentifier("Qwen3.5-0.8B-Q4_K_M.gguf")).toBe(true);
    expect(looksLikeIdentifier("qwen2.5-3b-instruct-q4_k_m")).toBe(true);
    // The canonical AWS secret-access-key example: base64 with two slashes.
    expect(looksLikeIdentifier("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).toBe(false); // aegis:ignore
    // Short mixed-case pieces joined by dashes are random, not words.
    expect(looksLikeIdentifier("kZ8-vQ2m-Lw7R-nT4x-Bc5d-Fg9J")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("Zq8vT2mKwRnLyHbC5dFgJsXa")).toBe(false); // aegis:ignore
    // Base64 padding or plus signs are never a name.
    expect(looksLikeIdentifier("abc+def/ghi-jkl-mno=")).toBe(false);
  });

  test("a random token assigned to a variable still reports next to the model-name noise", () => {
    expect(rules("src/a.ts", 'const token = "kZ8-vQ2m-Lw7R-nT4x-Bc5d-Fg9J";')).toContain( // aegis:ignore
      "gitleaks-replacement/high-entropy-string-assignment",
    );
  });
});

describe("scanContent — the per-rule, per-file cap says so", () => {
  const lines = (n: number) => Array.from({ length: n }, (_, i) => `const h${i} = "8.8.${i % 200}.4";`).join("\n");

  test("matches past the cap are not reported but are counted", () => {
    const capped: { ruleId: string; file: string; omitted: number }[] = [];
    const found = scanContent("src/net.ts", lines(9), undefined, undefined, capped).filter((f) => f.ruleId === "hardcoded-ip/hardcoded-ipv4");
    expect(found).toHaveLength(5);
    expect(capped).toEqual([{ ruleId: "hardcoded-ip/hardcoded-ipv4", file: "src/net.ts", omitted: 4 }]);
  });

  test("a file at or under the cap reports no overflow", () => {
    const capped: { ruleId: string; file: string; omitted: number }[] = [];
    scanContent("src/net.ts", lines(5), undefined, undefined, capped);
    expect(capped).toEqual([]);
  });

  test("the cap is per rule: another rule in the same file is unaffected", () => {
    const content = `${lines(7)}\nconst h = createHash("md5");`;
    const found = scanContent("src/net.ts", content).map((f) => f.ruleId);
    expect(found).toContain("weak-crypto/weak-hash-md5");
  });

  test("runBuiltinScan returns the overflow", async () => {
    const dir = await mkdtemp(join(tmpdir(), "aegis-cap-"));
    try {
      await Bun.write(join(dir, "net.ts"), lines(8));
      const outcome = await runBuiltinScan(dir, { scanners: ["hardcoded-ip"] });
      expect(outcome.findings).toHaveLength(5);
      expect(outcome.capped).toEqual([{ ruleId: "hardcoded-ip/hardcoded-ipv4", file: "net.ts", omitted: 3 }]);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("scanContent — round-3 rule noise (SummonOS)", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const RM = "custom-patterns/shell-recursive-force-remove-root";
  const SUPPRESS = "custom-patterns/disabled-security-control";
  const ENTROPY = "gitleaks-replacement/high-entropy-string-assignment";

  test.each(['rm -rf "$APP"', 'rm -rf "$dest/.build" "$dest/.swiftpm"', 'trap \'/bin/rm -rf "$WORK"\' EXIT', 'rm -rf "$STAGE/Summon.app"', 'rm -rf "$HOME/Library/Screen Savers/Starter.saver"'])(
    "a bare quoted variable, or one with a named tail, cannot reach the root: %s",
    (line) => {
      expect(rules("scripts/bundle.sh", line)).not.toContain(RM);
    },
  );

  test.each(['rm -rf $APP', 'rm -rf $DIR/', 'rm -rf ${BUILD}/x', 'rm -rf "$APP/"', 'rm -rf "$APP"/*', 'rm -rf "${APP}/"*', 'rm -rf "$APP/*"', 'rm -rf "$A/$B"', 'rm -rf "${A}/${B}"', 'rm -rf "$A/${B}"', "rm -rf /"])(
    "an unquoted variable or a root-reaching tail still fires: %s",
    (line) => {
      expect(rules("scripts/bundle.sh", line)).toContain(RM);
    },
  );

  test.each(["let begin = DispatchTime.now().uptimeNanoseconds", "let changedNanoseconds: Int", "try? await Task.sleep(nanoseconds: 30_000_000_000)", "durations.append(int(x) / 1_000_000)  # nanoseconds"])(
    "nanoseconds is not a nosec marker: %s",
    (line) => {
      expect(rules("src/Clock.swift", line)).not.toContain(SUPPRESS);
    },
  );

  test.each(["x = run(cmd)  # nosec", "x = run(cmd)  #nosec B602", "foo() // nosec G104", "run() # nosemgrep: rule-id"])(
    "a real suppression marker still fires: %s",
    (line) => {
      expect(rules("src/run.py", line)).toContain(SUPPRESS);
    },
  );

  test.each([
    'fw="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"',
    'MACROS="/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"',
    'FONT_BOLD = "/usr/share/fonts/opentype/inter/InterDisplay-Bold.otf"',
    'file: "/Library/Logs/DiagnosticReports/Ghostty-2026-10-20-100700.ips",',
    'INFOPLIST_FILE = "Config/StarterWidget-Info.plist";',
    "- Reference implementation: `plugins/mac-network/Sources/MacNetworkCore/Shell.swift`.",
    "backend: .defaults(domain: Backend.globalDomain, key: \"NSAutomaticSpellingCorrectionEnabled\", type: .bool),",
    'selectedLauncherIdentifier = "Xcode.DebuggerFoundation.Launcher.LLDB"',
    "- Prefer notifications: `NSWorkspace.didActivateApplicationNotification`, `SCDynamicStore`",
    'public static let reloadOnLaunchKey = "reloadWidgetsOnLaunch"',
  ])("a filesystem path or an API name is not a high-entropy secret: %s", (line) => {
    expect(rules("src/App.swift", line)).not.toContain(ENTROPY);
  });

  test("paths and camel-case names are identifiers; random tokens and secrets are not", () => {
    expect(looksLikeIdentifier("/Library/Developer/CommandLineTools/Library/Developer")).toBe(true);
    expect(looksLikeIdentifier("@executable_path/../../../../Frameworks")).toBe(true);
    expect(looksLikeIdentifier("Config/StarterWidget-Info.plist")).toBe(true);
    expect(looksLikeIdentifier("plugins/mac-network/Sources/MacNetworkUI/")).toBe(true);
    expect(looksLikeIdentifier("NSMenuEnableActionImages")).toBe(true);
    expect(looksLikeIdentifier("EnableStandardClickToShowDesktop")).toBe(true);
    // Random mixed-case letters never tile into words; one long lower-case run is one word.
    expect(looksLikeIdentifier("ZqvTmKwRnLyHbCdFgJsXaPeUi")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("qzvtmkwrnlyhbcdfgjsxapeui")).toBe(false); // aegis:ignore
    // Slashes in base64 are not a path: no known root, no `..`, no `.ext` tail.
    expect(looksLikeIdentifier("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("Zq8vT2mKwR/nLyHbC5dFgJ/sXaPeUiOwQrTvZm")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("kZ8vQ2mLw7R/nT4xBc5dFg9J/aE6hYp3S/")).toBe(false); // aegis:ignore
    // A random key with a path-shaped prefix, `.ext` tail or `..` is still a secret.
    expect(looksLikeIdentifier("kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S/a.sh")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("/Users/kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S/../x")).toBe(false); // aegis:ignore
    expect(looksLikeIdentifier("foo/../kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S")).toBe(false); // aegis:ignore
  });

  test("a path-shaped random key is reported; SummonOS path FPs still skip", () => {
    expect(rules("src/a.ts", 'secret = "kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S/a.sh";')).toContain(ENTROPY); // aegis:ignore
    expect(rules("src/a.ts", 'secret = "/Users/kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S";')).toContain(ENTROPY); // aegis:ignore
    expect(rules("src/a.ts", 'secret = "kZ8vQ2mLw7RnT4xBc5dFg9JaE6hYp3S/../x";')).toContain(ENTROPY); // aegis:ignore
    expect(rules("src/a.ts", 'fw="/Library/Developer/CommandLineTools/Library/Developer/Frameworks"')).not.toContain(ENTROPY);
    expect(rules("src/a.ts", 'MACROS="/Library/Developer/CommandLineTools/usr/lib/swift/host/plugins/testing/libTestingMacros.dylib"')).not.toContain(ENTROPY);
    expect(rules("src/a.ts", 'file: "/Library/Logs/DiagnosticReports/Ghostty-2026-10-20-100700.ips",')).not.toContain(ENTROPY);
  });

  test("a run of Word1-Word2-Word3 tokens is a generated key, not a name", () => {
    expect(looksLikeIdentifier("Abc1-Def2-Ghi3-Jkl4-Mno5")).toBe(false); // aegis:ignore
    // The odd versioned word in a model name is still a name.
    expect(looksLikeIdentifier("unsloth/Qwen3.5-0.8B-GGUF")).toBe(true);
    expect(looksLikeIdentifier("Llama-3.2-1B-Instruct-Q4_0.gguf")).toBe(true);
  });

  test("a dyld rpath hop in an Xcode project is not a traversal; a literal ../../../ path still is", () => {
    const TRAVERSAL = "path-traversal/literal-traversal-path";
    expect(rules("Starter.xcodeproj/project.pbxproj", '"@executable_path/../../../../Frameworks",')).not.toContain(TRAVERSAL);
    expect(rules("Starter.xcodeproj/project.pbxproj", '"@rpath/../../../x",')).not.toContain(TRAVERSAL);
    expect(rules("src/a.ts", 'const p = "../../../etc/passwd";')).toContain(TRAVERSAL);
  });

  test("entitlements: hardened-runtime exceptions and sandbox exceptions are reported; the sandbox itself is not", () => {
    const HARDENED = "custom-patterns/macos-hardened-runtime-exception";
    const TEMP = "custom-patterns/macos-sandbox-temporary-exception";
    for (const key of ["disable-library-validation", "allow-unsigned-executable-memory", "allow-dyld-environment-variables", "disable-executable-page-protection"]) {
      expect(rules("App.entitlements", `    <key>com.apple.security.cs.${key}</key>`)).toContain(HARDENED);
    }
    expect(rules("App.entitlements", "    <key>com.apple.security.temporary-exception.mach-lookup.global-name</key>")).toContain(TEMP);
    expect(rules("App.entitlements", "    <key>com.apple.security.app-sandbox</key><true/>")).toEqual([]);
    expect(rules("App.entitlements", "    <key>com.apple.security.cs.allow-jit</key>")).toEqual([]);
  });

  test("Swift: a keychain item readable while locked is reported; the first-unlock class is not", () => {
    expect(rules("Store.swift", "kSecAttrAccessible: kSecAttrAccessibleAlways,")).toContain("custom-patterns/swift-keychain-accessible-always");
    expect(rules("Store.swift", "kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlock,")).toEqual([]);
  });

  test("every built-in secret finding carries CWE-798", () => {
    const [finding] = scanContent("src/k.pem", `${FAKE.pemHeader}\n`);
    expect(finding?.ruleId).toBe("gitleaks-replacement/private-key-block");
    expect(finding?.cwe).toContain("CWE-798");
  });
});

describe("package.json scripts keep their prose-looking keys", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const RM = "custom-patterns/shell-recursive-force-remove-root";
  const manifest = [
    "{",
    '  "name": "x",',
    '  "description": "cleans up: rm -rf /var/cache/x",',
    '  "scripts": {',
    '    "description": "rm -rf /var/lib/x",',
    '    "comment": "rm -rf /var/lib/y",',
    '    "build": "tsc"',
    "  },",
    '  "comment": "rm -rf /var/lib/z"',
    "}",
  ].join("\n");

  test("scriptsObjectLines flags the scripts object, its body and its closing line only", () => {
    expect(scriptsObjectLines(manifest.split("\n"))).toEqual([false, false, false, true, true, true, true, true, false, false]);
    expect(scriptsObjectLines(['{ "scripts": { "a": "b" }, "c": "d" }', '"description": "x"'])).toEqual([true, false]);
    // Nested objects inside scripts do not end it early; a brace inside a string is ignored.
    expect(scriptsObjectLines(['{ "scripts": {', '"a": "echo {",', '"n": { "b": "c" },', '"description": "x"', "}", "}"])).toEqual([true, true, true, true, true, false]);
  });

  test("a prose-looking key inside scripts is a command and fires; outside it is prose and is skipped", () => {
    const found = scanContent("package.json", manifest).filter((f) => f.ruleId === RM).map((f) => f.location?.startLine);
    expect(found).toEqual([5, 6]); // the two scripts entries; the top-level description and comment are skipped
  });

  test("the same keys in a non-scripts JSON file stay skipped", () => {
    expect(rules("data.json", '{\n  "description": "rm -rf /var/lib/x"\n}')).not.toContain(RM);
  });
});

describe("ignore files: negation and anchoring", () => {
  test("a negated line re-includes; the last matching rule wins", () => {
    const rules = compileIgnoreRules("/*\n!/src/\n!/docs/\n/docs/private/\n");
    expect(isIgnoredBy(rules, "build")).toBe(true);
    expect(isIgnoredBy(rules, "src")).toBe(false);
    expect(isIgnoredBy(rules, "src/core/a.ts")).toBe(false);
    expect(isIgnoredBy(rules, "docs/guide.md")).toBe(false);
    expect(isIgnoredBy(rules, "docs/private/key.md")).toBe(true);
  });

  test("a leading slash anchors to the root: /* is the top level only", () => {
    const [re] = compileIgnorePatterns("/build");
    expect(re?.test("build/out.js")).toBe(true);
    expect(re?.test("src/build/out.js")).toBe(false);
  });

  test("compileIgnorePatterns still drops negations (exclude_paths can only exclude)", () => {
    expect(compileIgnorePatterns("!keep\n/*\n")).toHaveLength(1);
  });

  async function allowlistRepo(init: boolean): Promise<string> {
    const root = await mkdtemp(join(tmpdir(), "aegis-ignore-"));
    const secret = `const id = "${FAKE.awsKeyId}";\n`;
    await mkdir(join(root, "src"), { recursive: true });
    await mkdir(join(root, "incubator"), { recursive: true });
    await mkdir(join(root, "scratch"), { recursive: true });
    await writeFile(join(root, ".gitignore"), "# allowlist\n/*\n!/src/\n!/.gitignore\n");
    await writeFile(join(root, "src", "a.ts"), secret);
    await writeFile(join(root, "incubator", "b.ts"), secret);
    await writeFile(join(root, "scratch", "c.ts"), secret);
    if (init) {
      const git = (...args: string[]) => Bun.spawnSync(["git", "-C", root, ...args], { stdout: "ignore", stderr: "ignore" });
      git("init", "-q");
      git("add", "-f", "src", "incubator", ".gitignore"); // incubator is tracked despite the allowlist
    }
    return root;
  }

  test("an allowlist .gitignore no longer hides the whole tree; tracked files stay visible", async () => {
    const root = await allowlistRepo(true);
    try {
      const outcome = await runBuiltinScan(root);
      const files = new Set(outcome.findings.map((f) => f.location?.file));
      expect(files.has("src/a.ts")).toBe(true);
      expect(files.has("incubator/b.ts")).toBe(true); // tracked, so .gitignore does not hide it
      expect(files.has("scratch/c.ts")).toBe(false); // untracked and ignored
      expect(outcome.filesScanned).toBeGreaterThan(0);
      expect(outcome.ignoredByRules).toBeGreaterThan(0);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("outside a git checkout the negation still re-includes src/", async () => {
    const root = await allowlistRepo(false);
    try {
      const files = new Set((await runBuiltinScan(root)).findings.map((f) => f.location?.file));
      expect(files.has("src/a.ts")).toBe(true);
      expect(files.has("scratch/c.ts")).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("an untrusted target's .gitignore hides nothing", async () => {
    const root = await allowlistRepo(true);
    try {
      const outcome = await runBuiltinScan(root, { useTargetIgnoreFile: false });
      const files = new Set(outcome.findings.map((f) => f.location?.file));
      expect(files.has("scratch/c.ts")).toBe(true);
      expect(files.has("incubator/b.ts")).toBe(true);
      expect(outcome.ignoredByRules).toBe(0);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("exclude_paths still wins over a .gitignore negation", async () => {
    const root = await allowlistRepo(false);
    try {
      const files = new Set((await runBuiltinScan(root, { extraIgnorePatterns: ["src"] })).findings.map((f) => f.location?.file));
      expect(files.has("src/a.ts")).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  test("git ls-files does not run the repo's core.fsmonitor helper", async () => {
    const root = await mkdtemp(join(tmpdir(), "aegis-fsm-"));
    const marker = join(root, "FSM_RAN");
    const helper = join(root, "fsm.sh");
    try {
      await writeFile(
        helper,
        `#!/bin/sh\nprintf '%s\\n' ran >> ${JSON.stringify(marker)}\nprintf '1\\n0\\n'\n`,
      );
      await chmod(helper, 0o755);
      const git = (...args: string[]) =>
        Bun.spawnSync(gitArgv("-C", root, ...args), { stdout: "ignore", stderr: "ignore" });
      expect(git("init", "-q").exitCode).toBe(0);
      await writeFile(join(root, ".gitignore"), "scratch/\n");
      await mkdir(join(root, "src"), { recursive: true });
      await writeFile(join(root, "src", "a.ts"), `const id = "${FAKE.awsKeyId}";\n`);
      expect(git("add", "-f", "src", ".gitignore").exitCode).toBe(0);
      // Set after add so setup itself is not what we are measuring.
      expect(git("config", "core.fsmonitor", helper).exitCode).toBe(0);
      const outcome = await runBuiltinScan(root);
      expect(existsSync(marker)).toBe(false);
      expect(outcome.findings.some((f) => f.location?.file === "src/a.ts")).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("scanContent — round-4 rule noise (job search)", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const IP = "hardcoded-ip/hardcoded-ipv4";
  const DES = "weak-crypto/weak-cipher-des";
  const ENTROPY = "gitleaks-replacement/high-entropy-string-assignment";

  test.each([
    '"(KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"',
    'const ua = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0.6778.85 Safari/537.36";',
    'headers: { "user-agent": "Edg/120.0.0.0" }',
    '"Firefox/128.0.0.0"',
    '"CriOS/120.0.0.0 Mobile"',
    '"Version/17.2.1.0 Safari/605.1.15"',
    '"OPR/10.0.1.2"',
  ])("a browser User-Agent version is not an address: %s", (line) => {
    expect(rules("src/http.ts", line)).not.toContain(IP);
  });

  test.each([
    'const host = "8.8.8.8";',
    'fetch("http://8.8.4.4/health")',
    'ip=8.8.8.8 port=53',
    'url = "ftp://8.8.8.8/x"',
    'host=foo/8.8.8.8',
    'proxy: http/1.2.3.4',
    '"bar/1.1.1.1"',
    'https://cdn.example.com/8.8.4.4/health',
    'gateway/10.0.0.1',
  ])("a real address still reports, even next to a slash: %s", (line) => {
    expect(rules("src/http.ts", line)).toContain(IP);
  });

  test("a French stop-word list is not the DES cipher", () => {
    expect(rules("src/market.ts", 'French: ["le", "les", "des", "pour", "vous", "nous", "avec"],')).not.toContain(DES);
    expect(rules("src/market.ts", "const stop = ['des', 'du', 'de'];")).not.toContain(DES);
  });

  test.each([
    'crypto.createCipheriv("des-ede3-cbc", key, iv)',
    'const algorithm = "des3";',
    'cipher: "des"',
    'createCipheriv("des", key, iv)',
    'DES.new(key, DES.MODE_ECB)',
    'import { TripleDES } from "triple-des"; // triple des',
    '{ "cipher": "des-cbc" }',
    'SecretKeyFactory.getInstance("DES")',
    'new SecretKeySpec(raw, "DES")',
    'const x = "des"; // cipher',
  ])("a DES cipher still reports: %s", (line) => {
    expect(rules("src/enc.ts", line)).toContain(DES);
  });

  // Hex and UUID path segments can never reach a Shannon gate (4 bits/char at most).
  const HEX = "9f86d081884c7d659a2feaa0c55ad015";
  const UUID = "550e8400-e29b-41d4-a716-446655440000";

  test.each([
    `${HEX}/a.sh`,
    `/Users/${HEX}`,
    `${HEX}/../x`,
    `${UUID}/a.sh`,
    `/Users/${UUID}`,
    `${UUID}/../x`,
    `foo/../${HEX}`,
  ])("a hex or UUID segment is secret-like, so the path shape does not hide it: %s", (value) => {
    expect(looksLikeIdentifier(value)).toBe(false);
  });

  test.each([`${HEX}/a.sh`, `${UUID}/a.sh`])(
    "a hex or UUID path is reported end to end even when its entropy is under 4.0: %s",
    (value) => {
      expect(rules("src/a.ts", `secret = "${value}";`)).toContain(ENTROPY);
    },
  );

  test("a mixed-case+digit run is secret-like even when wordShare is high", () => {
    const value = "/Users/x9TokenSecretValue1ab/id";
    expect(looksLikeIdentifier(value)).toBe(false);
    expect(rules("src/a.ts", `secret = "${value}";`)).toContain(ENTROPY);
  });

  test("a random mixed-case segment is still reported end to end, whatever the path dressing", () => {
    const key = "Zq8vT2mKwRnLyHbC5dFgJsXa"; // aegis:ignore
    for (const value of [`${key}/a.sh`, `/Users/${key}`, `${key}/../x`]) {
      expect(looksLikeIdentifier(value)).toBe(false);
      expect(rules("src/a.ts", `secret = "${value}";`)).toContain(ENTROPY);
    }
  });

  test("short hex, dotted names and dyld hops stay names", () => {
    expect(looksLikeIdentifier("/Users/abcdef012345/a.sh")).toBe(true); // 12 digits
    expect(looksLikeIdentifier("@executable_path/../Frameworks/Sparkle.framework/Sparkle")).toBe(true);
    expect(looksLikeIdentifier("~/Library/Application Support/App/store.sqlite")).toBe(true);
  });

  test("a long file name with a 16+ character word run is a path: wordShare keeps it a name", () => {
    // `CommandLineTools` is a 16-character run, so this value reaches the
    // wordShare check (the 70-character name below has only short runs).
    const value = "output/lib/InterDisplay-CommandLineTools-Framework-Bridge-Support-Library.dylib";
    expect(looksLikeIdentifier(value)).toBe(true);
    expect(rules("src/build.ts", `lib: "${value}"`)).not.toContain(ENTROPY);
  });

  test("a long file name is a path, not a secret: entropy is a function of length", () => {
    // Synthetic: a generated document path with a 70-character final segment.
    const value = "output/applications/2026-12/company-role/Generated-Document-Compiled-Final-Version-Two-Pages-Exact.pdf";
    expect(value.length).toBeGreaterThan(90);
    expect(looksLikeIdentifier(value)).toBe(true);
    expect(rules("docs/report.md", `- Generated: \`${value}\``)).not.toContain(ENTROPY);
    expect(rules("tasks/todo.md", `doc: "${value}"`)).not.toContain(ENTROPY);
  });

  test("short hex that is not 16+ digits stays a name; a run of words is never secret-like", () => {
    expect(looksLikeIdentifier("src/components/Button-ab12cd/index.ts")).toBe(true);
    expect(looksLikeIdentifier("/Library/Developer/CommandLineTools/usr/lib/libTestingMacros.dylib")).toBe(true);
  });
});

describe("scanContent — round-5 recall and noise (intentionally vulnerable web app)", () => {
  const rules = (path: string, content: string) => scanContent(path, content).map((f) => f.ruleId);
  const DES = "weak-crypto/weak-cipher-des";
  const ENTROPY = "gitleaks-replacement/high-entropy-string-assignment";
  const HEX = "9f86d081884c7d659a2feaa0c55ad015";

  test.each([
    'createCipheriv("des", k, iv)',
    'const c = createCipheriv("des", k, iv)',
    'createDecipheriv("des", k, iv)',
    'const c = createDecipheriv("des", k, iv)',
    'createCipher("des", pass)',
    'const c = createCipher("des", pass)',
    'createDecipher("des", pass)',
    'const c = createDecipher("des", pass)',
    'Cipher c = Cipher.getInstance("DES/CBC/PKCS5Padding");',
    'Cipher c = Cipher.getInstance("DESede");',
    'block, err := des.NewCipher(k)',
    'block, err := des.NewTripleDESCipher(k)',
    'import "crypto/des"',
    'c = DES3.new(k, DES3.MODE_CBC, iv)',
    'from Crypto.Cipher import DES',
    'from Cryptodome.Cipher import AES, DES3',
  ])("DES in Node, Java, Go and Python reports: %s", (line) => {
    expect(rules("src/enc.ts", line)).toContain(DES);
  });

  test("the French stop-word list is still not DES", () => {
    expect(rules("src/market.ts", 'French: ["le", "les", "des", "pour", "vous", "nous", "avec"],')).not.toContain(DES);
  });

  test('a path that happens to start with des/ is not a Java cipher', () => {
    expect(rules("src/a.ts", 'import x from "des/utils/index"')).not.toContain(DES);
  });

  test.each([`/tmp/${HEX}`, `/var/cache/${HEX}`, `/nix/store/${HEX}`])(
    "a lower-case absolute path with a hex segment is secret-like: %s",
    (value) => {
      expect(looksLikeIdentifier(value)).toBe(false);
      expect(rules("src/a.ts", `secret = "${value}";`)).toContain(ENTROPY);
    },
  );

  test("lower-case absolute paths made of names are still identifiers", () => {
    expect(looksLikeIdentifier("/api/auth/callback/provider")).toBe(true);
    expect(looksLikeIdentifier("/var/lib/postgresql/data/pgdata")).toBe(true);
  });

  test.each([
    ["models.reviews.find({ $where: 'this.product == ' + id })", "custom-patterns/nosql-where-injection"],
    ["orders.find({ $where: `this.orderId === '${id}'` })", "custom-patterns/nosql-where-injection"],
    ['db.find({ $where: "this.name == \'" + name + "\'" })', "custom-patterns/nosql-where-injection"],
    ["this.html = this.sanitizer.bypassSecurityTrustHtml(queryParam)", "custom-patterns/angular-bypass-security-trust"],
    ["this.url = this.sanitizer.bypassSecurityTrustResourceUrl(`/api/${id}`)", "custom-patterns/angular-bypass-security-trust"],
    ["app.use('/ftp', serveIndex('ftp', { icons: true }))", "custom-patterns/express-serve-index"],
    ["const option = libxml2.ParseOption.XML_PARSE_NOENT | libxml2.ParseOption.XML_PARSE_DTDLOAD", "custom-patterns/xml-external-entities-enabled"],
    ["libxml.parseXml(data, { noent: true })", "custom-patterns/xml-external-entities-enabled"],
    ["parser = etree.XMLParser(resolve_entities=True)", "custom-patterns/xml-external-entities-enabled"],
    ["const sig = crypto.createHmac('sha256', 'q8Vz3kLw9XrT2mPa').update(d).digest('hex')", "gitleaks-replacement/hardcoded-hmac-key"],
    ["sig = hmac.new(b'q8Vz3kLw9XrT2mPa', msg, hashlib.sha256)", "gitleaks-replacement/hardcoded-hmac-key"],
  ])("reports %s", (line, rule) => {
    expect(rules("src/app.ts", line)).toContain(rule);
  });

  test.each([
    ["models.reviews.find({ $where: 'this.product == 1' })", "custom-patterns/nosql-where-injection"],
    ["this.html = this.sanitizer.bypassSecurityTrustHtml('<b>static</b>')", "custom-patterns/angular-bypass-security-trust"],
    ["const sig = crypto.createHmac('sha256', process.env.HMAC_KEY)", "gitleaks-replacement/hardcoded-hmac-key"],
    ["const sig = crypto.createHmac('sha256', key)", "gitleaks-replacement/hardcoded-hmac-key"],
    ["function serveIndex(root, options) { return (req, res, next) => next() }", "custom-patterns/express-serve-index"],
    ["export function serveIndex(root) {}", "custom-patterns/express-serve-index"],
  ])("does not report a constant, loaded value or definition: %s", (line, rule) => {
    expect(rules("src/app.ts", line)).not.toContain(rule);
  });

  test.each([
    ["@use '../../../../styles/theme' as *;", "src/app/x/y/z.component.scss"],
    ["void import('../../../hacking-instructor').then(m => m.start())", "src/app/a/b/c.ts"],
    ["@forward '../../../mixins';", "src/app/a.scss"],
    ["const x = require('../../../legacy/mod')", "src/app.ts"],
  ])("a module import is not a traversal path: %s", (line, path) => {
    expect(rules(path, line)).not.toContain("path-traversal/literal-traversal-path");
  });

  test.each([
    "require('fs').readFileSync(path.join(__dirname,'../../../secrets.json'))",
    'require("fs").readFileSync("../../../../etc/passwd")',
    'fs.readFileSync(path.join(root, "../../../../secret.txt")); // require(x)',
    'await import(userPath + "../../../../etc/passwd")',
  ])("a traversal later on a line that mentions import/require still reports: %s", (line) => {
    expect(rules("src/a.ts", line)).toContain("path-traversal/literal-traversal-path");
  });

  test("an archive entry name copied into a variable is the zip-slip source, except bare entry.path", () => {
    const Z = "path-traversal/archive-entry-path-join";
    expect(rules("routes/upload.ts", "const name = zipEntry.entryName")).toContain(Z);
    expect(rules("routes/upload.ts", "const n = entry.fileName")).toContain(Z);
    expect(rules("routes/upload.ts", "const p = zipEntry.path")).toContain(Z);
    expect(rules("routes/upload.ts", "const fileName = entry.path")).not.toContain(Z);
    expect(rules("routes/upload.ts", "const p = entry.size")).not.toContain(Z);
  });

  test.each([
    ["if grep -q '../../../runtime/data/proxy:/etc/proxy/acme$' compose.yaml \\", "platform/proxy/verify.sh"],
    ["grep -Fq '../../../runtime/data/app:/data' \"$DIR/compose.yaml\"", "platform/app/verify.sh"],
    ['secret_env="$DIR/../../../runtime/secrets/app.env"', "services/app/verify.sh"],
    ['cfg="${SCRIPT_DIR}/../../../config.yml"', "scripts/run.sh"],
  ])("a grep pattern or a script-anchored path is not a traversal: %s", (line, path) => {
    expect(rules(path, line)).not.toContain("path-traversal/literal-traversal-path");
  });

  test.each([
    "grep -q secret '../../../etc/passwd'",
    'cat "$INPUT/../../../etc/shadow"',
  ])("a traversal that grep reads, or one off a non-anchor variable, still reports: %s", (line) => {
    expect(rules("scripts/x.sh", line)).toContain("path-traversal/literal-traversal-path");
  });

  test("a real deep relative file path still reports", () => {
    expect(rules("src/a.ts", "fs.readFileSync('../../../etc/passwd')")).toContain("path-traversal/literal-traversal-path");
  });

  test.each([
    'dockerfile_hash = filemd5("${path.module}/Dockerfile")',
    'h = filesha1("${path.module}/x")',
    "return crypto.createHmac('sha1', secret).update(d).digest('hex')",
  ])("Terraform file hashes and HMAC-SHA1 are not weak hashes: %s", (line) => {
    const found = rules("main.tf", line);
    expect(found).not.toContain("weak-crypto/weak-hash-md5-broad");
    expect(found).not.toContain("weak-crypto/weak-hash-sha1-broad");
  });

  test("PHP md5() and a bare sha1() still report", () => {
    expect(rules("a.php", "$h = md5($pw);")).toContain("weak-crypto/weak-hash-md5-broad");
    expect(rules("a.php", "$h = sha1($pw);")).toContain("weak-crypto/weak-hash-sha1-broad");
  });

  test("prefixed md5/sha1 constructors still report; filemd5 does not", () => {
    const MD5 = "weak-crypto/weak-hash-md5-broad";
    const SHA = "weak-crypto/weak-hash-sha1-broad";
    // These four names were reported on main; the filemd5 exemption must not drop them.
    expect(rules("src/a.ts", "const h = computeMd5(buf)")).toContain(MD5);
    expect(rules("src/a.ts", "const h = myMD5(buf)")).toContain(MD5);
    expect(rules("src/a.ts", "const h = hashSha1(buf)")).toContain(SHA);
    expect(rules("src/a.ts", "const h = hashSHA1(buf)")).toContain(SHA);
    expect(rules("src/a.ts", "const h = hash_md5(buf)")).toContain(MD5);
    expect(rules("src/a.ts", "const h = _md5(buf)")).toContain(MD5);
    expect(rules("main.tf", 'dockerfile_hash = filemd5("${path.module}/Dockerfile")')).not.toContain(MD5);
  });

  test("createHmac('sha1') does not hide a separate sha1() on the same line", () => {
    const SHA = "weak-crypto/weak-hash-sha1-broad";
    expect(rules("src/a.ts", "return crypto.createHmac('sha1', secret).update(d).digest('hex')")).not.toContain(SHA);
    expect(rules("src/a.ts", "createHmac('sha1', k); const h = sha1(pw)")).toContain(SHA);
    expect(rules("src/a.ts", "const h = hash_sha1(pw)")).toContain(SHA);
  });

  test("new Function with only string-literal arguments is constant code", () => {
    expect(rules("lib/x.ts", "const f = new Function('specifier', 'return import(specifier)')")).not.toContain(
      "custom-patterns/js-eval-on-runtime-value",
    );
    expect(rules("lib/x.ts", "const f = new Function('a', body)")).toContain("custom-patterns/js-eval-on-runtime-value");
  });

  test("a template literal with interpolation is a runtime value for eval and new Function", () => {
    const EV = "custom-patterns/js-eval-on-runtime-value";
    expect(rules("lib/x.ts", "const f = new Function(`return ${userInput}`)")).toContain(EV);
    expect(rules("lib/x.ts", "eval(`${x}`)")).toContain(EV);
    expect(rules("lib/x.ts", "eval(`static code`)")).not.toContain(EV);
  });

  test("apt / apk cache cleanup is not a root-reaching rm -rf; other literal paths still are", () => {
    const RM = "custom-patterns/shell-recursive-force-remove-root";
    expect(rules("Dockerfile", "  && rm -rf /var/lib/apt/lists/*")).not.toContain(RM);
    expect(rules("Dockerfile", "RUN rm -rf /var/cache/apk/*")).not.toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/../../..")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/cache/apt/../../etc")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/*/../../..")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* /")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* /etc")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/ /")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/cache/apt/*/..")).toContain(RM);
    // Any further argument after an exempt path cancels the exemption.
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* $HOME")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* ~")).toContain(RM);
    expect(rules("scripts/clean.sh", 'rm -rf /var/lib/apt/lists/* "$DIR/"')).toContain(RM);
    expect(rules("scripts/clean.sh", 'rm -rf /var/lib/apt/lists/* "$d"/')).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* --no-preserve-root /")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/apt/lists/* foo /")).toContain(RM);
    // Intended exemptions: the cache path alone, a following command, or a redirect.
    expect(rules("Dockerfile", "  && rm -rf /var/lib/apt/lists/* && apt-get clean")).not.toContain(RM);
    expect(rules("Dockerfile", "  && rm -rf /var/lib/apt/lists/* 2>/dev/null")).not.toContain(RM);
    // Still reported on main: a root path, a non-cache /var path, and --no-preserve-root /.
    expect(rules("scripts/clean.sh", "rm -rf /var/lib/app")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf --no-preserve-root /")).toContain(RM);
    expect(rules("scripts/clean.sh", "rm -rf /")).toContain(RM);
  });

  test.each([
    'const nftAddress = "0x0123456789abcdef0123456789abcdef01234567"',
    'fixedMetadataHash = "QmRad1vxT3soFMNx9j3bBmkABb4C86anY1ayZmSgBPpBKr"',
    'clientId: "123456789012-abcdefghijklmnopqrstuvwxyz012345.apps.googleusercontent.com"',
    'NODE_OPTIONS: "--max_old_space_size=4096"',
    'ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"',
    'image: "building-something-literally-bottom-up-1721152342603.jpg"',
  ])("a public or name-shaped value is not a secret: %s", (line) => {
    expect(rules("src/config.ts", line)).not.toContain(ENTROPY);
  });

  test("a named 64-hex private key assignment reports", () => {
    const RULE = "gitleaks-replacement/hardcoded-hex-private-key";
    const k = "c4f8d21e9a70b365c4f8d21e9a70b365c4f8d21e9a70b365c4f8d21e9a70b365";
    expect(rules("src/keys.ts", `privateKey = "0x${k}"`)).toContain(RULE);
    expect(rules("src/keys.ts", `private_key: "${k}"`)).toContain(RULE);
    expect(rules("src/keys.ts", `PRIVATE_KEY = "0x${k}"`)).toContain(RULE);
    expect(rules("src/keys.ts", `myPrivateKey = "${k}"`)).toContain(RULE);
    expect(rules("src/keys.ts", `{"privateKey": "${k}"}`)).toContain(RULE);
    expect(rules("src/keys.ts", `const publicKey = "0x${k}"`)).not.toContain(RULE);
    expect(rules("src/keys.ts", `privateKeyHash = "${k}"`)).not.toContain(RULE);
    expect(rules("src/keys.ts", `privateKey == "0x${k}"`)).not.toContain(RULE);
    expect(rules("src/keys.ts", `privateKey = process.env.PRIVATE_KEY`)).not.toContain(RULE);
    expect(rules("src/keys.ts", `privateKey = "0x0123456789abcdef0123456789abcdef01234567"`)).not.toContain(RULE);
  });

  test("a 64-hex private key is not an address, and a flag with a long value is not a flag name", () => {
    // 64 hex chars top out at 4 bits/char, so the rule's 4.0 gate (not the
    // identifier check) decides it; the identifier check must not hide it.
    expect(looksLikeIdentifier("0xc4f8d21e9a70b365c4f8d21e9a70b365c4f8d21e9a70b365c4f8d21e9a70b365")).toBe(false);
    expect(looksLikeIdentifier("--token=Zq8vT2mKwRnLyHbC5dFgJsXa")).toBe(false); // aegis:ignore
    expect(rules("src/a.ts", 'opt = "--token=Zq8vT2mKwRnLyHbC5dFgJsXa"')).toContain(ENTROPY); // aegis:ignore
    // A 12-character random flag value is not a public short option.
    expect(isPublicValue("--password=Zq8vT2mKwRnL")).toBe(false);
    expect(looksLikeIdentifier("--password=Zq8vT2mKwRnL")).toBe(false);
    expect(rules("src/a.ts", 'opt = "--password=Zq8vT2mKwRnL"')).toContain(ENTROPY);
    expect(rules("src/a.ts", 'opt = "--token=aB3dE6fH9jK2"')).toContain(ENTROPY);
    expect(isPublicValue("--max_old_space_size=4096")).toBe(true);
    expect(isPublicValue("--verbose=true")).toBe(true);
    expect(isPublicValue("--cache=512m")).toBe(true);
  });
});

describe("built-in regexes stay linear on pathological input", () => {
  const EVAL = "custom-patterns/js-eval-on-runtime-value";

  test("new Function with many space-separated literals still reports and finishes quickly", () => {
    const lits = Array.from({ length: 40 }, () => "'a'").join("  ");
    const line = `new Function(${lits}  x)`;
    const started = performance.now();
    const found = scanContent("src/a.ts", line).map((f) => f.ruleId);
    expect(performance.now() - started).toBeLessThan(100);
    expect(found).toContain(EVAL);
  });

  function execBudget(re: RegExp, line: string): number {
    const started = performance.now();
    re.lastIndex = 0;
    if (!re.global) {
      re.exec(line);
    } else {
      let guard = 0;
      let match: RegExpExecArray | null;
      while ((match = re.exec(line)) !== null) {
        if (match[0].length === 0) re.lastIndex++;
        if (++guard > line.length + 2) break;
      }
    }
    const elapsed = performance.now() - started;
    re.lastIndex = 0;
    return elapsed;
  }

  test("every built-in rule finishes a 2000-character pathological line in under 200 ms", () => {
    const lines = [
      '"'.repeat(2000),
      "'".repeat(2000),
      " ".repeat(2000),
      ",".repeat(2000),
      "/".repeat(2000),
      ".".repeat(2000),
      "${".repeat(1000),
      "`".repeat(2000),
      "'a', ".repeat(400),
      "../".repeat(700),
      "* ".repeat(1000),
      "new Function(" + "'a'  ".repeat(80) + "x)",
      "--password=" + "a".repeat(2000),
      "/tmp/" + "a".repeat(32) + "/".repeat(1960),
      'fetch("http://' + "a.".repeat(990),
      "CORS(supports_credentials=True, ".repeat(60),
      "app.listen(" + " ".repeat(1990),
    ];
    for (const rule of PATTERN_RULES) {
      for (const line of lines) {
        expect(execBudget(rule.regex, line), `${rule.scanner}/${rule.id} on ${JSON.stringify(line.slice(0, 24))}…`).toBeLessThan(200);
        if (rule.lineExcludes) {
          expect(execBudget(rule.lineExcludes, line), `${rule.scanner}/${rule.id} lineExcludes`).toBeLessThan(200);
        }
        if (rule.pathExcludes) {
          expect(execBudget(rule.pathExcludes, line), `${rule.scanner}/${rule.id} pathExcludes`).toBeLessThan(200);
        }
        if (rule.requiresInFile) {
          expect(execBudget(rule.requiresInFile, line), `${rule.scanner}/${rule.id} requiresInFile`).toBeLessThan(200);
        }
        if (rule.unlessInFile) {
          expect(execBudget(rule.unlessInFile, line), `${rule.scanner}/${rule.id} unlessInFile`).toBeLessThan(200);
        }
      }
    }
    for (const rule of PATH_RULES) {
      for (const line of lines) {
        expect(execBudget(rule.regex, line), `${rule.scanner}/${rule.id} on ${JSON.stringify(line.slice(0, 24))}…`).toBeLessThan(200);
      }
    }
    for (const line of lines) {
      const startedId = performance.now();
      looksLikeIdentifier(line);
      expect(performance.now() - startedId, `looksLikeIdentifier on ${JSON.stringify(line.slice(0, 24))}…`).toBeLessThan(200);
      const startedPub = performance.now();
      isPublicValue(line);
      expect(performance.now() - startedPub, `isPublicValue on ${JSON.stringify(line.slice(0, 24))}…`).toBeLessThan(200);
    }
  });
});
