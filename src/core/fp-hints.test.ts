import { describe, expect, test } from "bun:test";
import { scanContent } from "./builtin-scan.ts";
import {
  KEY_PREFIX_RE,
  PLACEHOLDER_ATTR_RE,
  PUBLIC_KEY_PREFIX_RE,
  SHA1_DEFINITION_RE,
  WEBSOCKET_HANDSHAKE_RE,
  likelyFalsePositive,
} from "./fp-hints.ts";
import { plainSummary } from "../report/reviewer.ts";
import { confidenceOf } from "./confidence.ts";
import { dedupeFindings } from "./dedupe.ts";
import type { NormalizedFinding } from "./findings.ts";

/** Deterministic base64 filler (a seeded LCG), so no fixture is a real key. */
function filler(length: number, seed = 7): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let x = seed;
  let out = "";
  for (let i = 0; i < length; i++) {
    x = (x * 1103515245 + 12345) % 2147483648;
    out += alphabet[(x >>> 16) % 64];
  }
  return out;
}

const hits = (path: string, content: string, rulePart: string) =>
  scanContent(path, content).filter((f) => f.ruleId.includes(rulePart));

describe("SHA-1 in a WebSocket handshake", () => {
  const handshake = [
    "-- minimal websocket server written for this test",
    "local function sha1(val)",
    ...Array.from({ length: 100 }, (_, i) => `local pad${i} = ${i}`),
    "local function accept_key(key)",
    '  return b64(sha1(key .. "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))',
    "end",
  ].join("\n");

  test("the handshake call and the sha1 definition are kept, marked likely FP", () => {
    const found = hits("server/ws.lua", handshake, "sha1");
    expect(found.length).toBe(2);
    for (const f of found) expect(f.likelyFalsePositive).toContain("WebSocket handshake");
  });

  test("SHA-1 of a password in a file without a handshake is not marked", () => {
    const found = hits("auth.lua", "local digest = sha1(password .. salt)\n", "sha1");
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toBeUndefined();
  });

  test("a SHA-1 call far from the handshake, not a definition, is not marked", () => {
    const content = [handshake, ...Array.from({ length: 60 }, (_, i) => `local more${i} = ${i}`), "local h = sha1(password)"].join("\n");
    const far = hits("server/ws.lua", content, "sha1").filter((f) => f.location!.startLine! > 150);
    expect(far.length).toBe(1);
    expect(far[0]!.likelyFalsePositive).toBeUndefined();
  });

  test("a SHA-1 password hash 20+ lines from the handshake, not a definition, is not marked", () => {
    const lines = ['local guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"', ...Array.from({ length: 24 }, (_, i) => `local pad${i} = ${i}`), "local stored = sha1(password)"];
    const found = hits("server/ws.lua", lines.join("\n"), "sha1").filter((f) => f.location!.startLine === lines.length);
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toBeUndefined();
  });

  test("a SHA-1 call within 10 lines of the handshake is marked likely FP", () => {
    const lines = ['local guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"', ...Array.from({ length: 8 }, (_, i) => `local pad${i} = ${i}`), "local accept = sha1(key)"];
    const found = hits("server/ws.lua", lines.join("\n"), "sha1").filter((f) => f.location!.startLine === lines.length);
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toContain("WebSocket handshake");
  });
});

describe("a DER public key (extension manifest key)", () => {
  const rsaPublic = `MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA${filler(300)}IDAQAB`;
  const rsaPrivate = `MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ${filler(300, 11)}`;

  test("a public key in a webpack config is kept, with both rules marked likely FP", () => {
    const found = scanContent("config/webpack.config.js", `      manifest.key = "${rsaPublic}";\n`);
    const ids = found.map((f) => f.ruleId).sort();
    expect(ids).toEqual(["custom-patterns/long-base64-blob", "gitleaks-replacement/high-entropy-string-assignment"]);
    for (const f of found) expect(f.likelyFalsePositive).toContain("public key");
  });

  test("a PKCS#8 private key body is still reported and not marked", () => {
    const found = scanContent("config/webpack.config.js", `      manifest.key = "${rsaPrivate}";\n`);
    expect(found.length).toBeGreaterThan(0);
    for (const f of found) expect(f.likelyFalsePositive).toBeUndefined();
  });

  test("random base64 is not mistaken for a public key", () => {
    const found = scanContent("src/blob.js", `const blob = "${filler(200, 3)}";\n`);
    expect(found.length).toBeGreaterThan(0);
    for (const f of found) expect(f.likelyFalsePositive).toBeUndefined();
  });

  test("EC and short-form RSA public key prefixes match; PKCS#1 private does not", () => {
    expect(PUBLIC_KEY_PREFIX_RE.test("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE" + filler(40))).toBe(true);
    expect(PUBLIC_KEY_PREFIX_RE.test("MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCB" + filler(40))).toBe(true);
    expect(PUBLIC_KEY_PREFIX_RE.test("MIIEpAIBAAKCAQEA" + filler(40))).toBe(false);
  });
});

describe("storage-key prefixes", () => {
  test("a namespace ending in its separator is kept, marked likely FP", () => {
    const found = hits("src/ui/chat.js", 'const KEY_PREFIX = "kbdnav.siteToolsCache.";\n', "high-entropy");
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toContain("key prefix");
  });

  test("a random token, even one ending in a dot, is not marked", () => {
    const found = hits("src/ui/chat.js", 'const SESSION_TOKEN = "Zq8Xv2Lm9Tb4Rk7Wp3Nc.";\n', "high-entropy");
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toBeUndefined();
  });

  test("shape checks: colon and slash namespaces pass; dotted random segments and a missing trailing separator do not", () => {
    const hint = (value: string) =>
      likelyFalsePositive({ ruleId: "gitleaks-replacement/high-entropy-string-assignment", value, index: 0, line: value, lineNo: 0, lines: [value] });
    expect(hint("widgetapp:sessionCache:")).toBeDefined();
    expect(hint("widgetapp/user/settings/")).toBeDefined();
    expect(hint("aB3xK9pQ.zT7mN2vR4.")).toBeUndefined();
    expect(hint("widgetapp.settings")).toBeUndefined();
    expect(hint("widgetapp.k8392017.")).toBeUndefined();
  });
});

describe("placeholder IPs in HTML inputs", () => {
  test("an address inside placeholder= is kept, marked likely FP", () => {
    const found = hits("src/pages/settings.html", '<input type="text" value="" placeholder="172.16.5.4:8080" size=40>\n', "hardcoded-ipv4");
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toContain("placeholder");
  });

  test("an address in value= on the same kind of line is not marked", () => {
    const found = hits("src/pages/settings.html", '<input type="text" placeholder="proxy host" value="172.16.5.4">\n', "hardcoded-ipv4");
    expect(found.length).toBe(1);
    expect(found[0]!.likelyFalsePositive).toBeUndefined();
  });
});

describe("confidence", () => {
  const base: NormalizedFinding = { scanner: "hardcoded-ip", ruleId: "hardcoded-ip/hardcoded-ipv4", message: "m", severity: "low", location: { file: "a.html", startLine: 1 } };
  test("likely FP and test paths are low; exact evidence is high; repetition across tools is not; otherwise medium", () => {
    expect(confidenceOf({ ...base, likelyFalsePositive: "x" })).toBe("low");
    expect(confidenceOf({ ...base, context: "test" })).toBe("low");
    expect(confidenceOf({ ...base, tools: ["semgrep", "weak-crypto"] })).toBe("medium");
    expect(confidenceOf({ ...base, scanner: "trufflehog", severity: "critical" })).toBe("high");
    expect(confidenceOf({ ...base, scanner: "trivy", packageName: "pkg", installedVersion: "1.0.0" })).toBe("high");
    expect(confidenceOf(base)).toBe("medium");
    expect(confidenceOf({ ...base, scanner: "zizmor", confidence: "high" })).toBe("high");
    expect(confidenceOf({ ...base, scanner: "zizmor", confidence: "high", context: "example" })).toBe("low");
  });

  test("a merged finding is likely-FP only when every tool's hit is", () => {
    const builtin: NormalizedFinding = { scanner: "gitleaks-replacement", ruleId: "gitleaks-replacement/high-entropy-string-assignment", message: "m", severity: "low", location: { file: "a.js", startLine: 3 }, cwe: ["CWE-798"], secretHash: "h", likelyFalsePositive: "prefix" };
    const truffle: NormalizedFinding = { scanner: "trufflehog", ruleId: "trufflehog/Generic", message: "m", severity: "high", location: { file: "a.js", startLine: 3 }, cwe: ["CWE-798"], secretHash: "h" };
    const merged = dedupeFindings([builtin, truffle]);
    expect(merged.length).toBe(1);
    expect(merged[0]!.likelyFalsePositive).toBeUndefined();
    expect(dedupeFindings([builtin])[0]!.likelyFalsePositive).toBe("prefix");
  });
});

describe("ReDoS guards for the new regexes", () => {
  const timed = (fn: () => unknown) => {
    const t0 = performance.now();
    fn();
    return performance.now() - t0;
  };
  /** Best of a few runs, so one scheduler hiccup does not decide the result. */
  const best = (fn: () => unknown) => Math.min(timed(fn), timed(fn), timed(fn));
  const defaultN = 100_000;
  // size: the realistic upper bound for that input; the built-in scan skips
  // lines longer than maxLineLength (2000), so KEY_PREFIX_RE sees at most that.
  const cases: [string, (n: number) => unknown, number?][] = [
    ["KEY_PREFIX_RE, long alternating segments with no trailing separator", (n) => KEY_PREFIX_RE.test(`${"a.".repeat(n)}a!`), 10_000],
    ["KEY_PREFIX_RE, long single segment", (n) => KEY_PREFIX_RE.test(`a${"b1".repeat(n)}`)],
    ["PLACEHOLDER_ATTR_RE, unterminated quote", (n) => { PLACEHOLDER_ATTR_RE.lastIndex = 0; return `placeholder="${"x".repeat(n)}`.match(PLACEHOLDER_ATTR_RE); }],
    ["PLACEHOLDER_ATTR_RE, many attribute starts", (n) => { PLACEHOLDER_ATTR_RE.lastIndex = 0; return "placeholder= ".repeat(n / 10).match(PLACEHOLDER_ATTR_RE); }],
    ["WEBSOCKET_HANDSHAKE_RE, near-miss GUID repeated", (n) => WEBSOCKET_HANDSHAKE_RE.test("258EAFA5-E914-47DA-95CA-".repeat(n / 20))],
    ["SHA1_DEFINITION_RE, many keywords without a name", (n) => SHA1_DEFINITION_RE.test("function ".repeat(n / 5))],
    ["PUBLIC_KEY_PREFIX_RE, long almost-prefix", (n) => PUBLIC_KEY_PREFIX_RE.test(`MII${"A".repeat(n)}`)],
    ["plainSummary, long token, quoted literal and link", (n) => plainSummary(`${"A".repeat(n)} '${"q".repeat(n)} http://${"b".repeat(n)} ${"-".repeat(n)}`)],
  ];
  // Robust against a slow or busy machine: an absolute cap of 1 s at n and at
  // 2n, and (once the times are above timer noise) doubling the input may at
  // most roughly triple the time. Quadratic backtracking would be about 4x.
  for (const [name, fn, size] of cases) {
    test(name, () => {
      const n = size ?? defaultN;
      fn(1000); // warm up the JIT
      const t1 = best(() => fn(n));
      const t2 = best(() => fn(2 * n));
      expect(t1).toBeLessThan(1000);
      expect(t2).toBeLessThan(1000);
      // The ratio only means something once n itself is above timer noise.
      if (t1 > 20) expect(t2 / t1).toBeLessThan(4);
    });
  }
});
