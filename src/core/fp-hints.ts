/**
 * Built-in false-positive hints. Each one recognises a shape that a built-in
 * rule reports but that is almost never the risk the rule is about. A hint
 * never drops a finding: the finding is kept, marked `likelyFalsePositive`
 * with the reason, and its confidence is set to `low` (see `confidence.ts`).
 *
 * Every regex here is linear: no nested quantifiers over overlapping
 * character classes, and every input is a single line or a fixed-size window.
 */
import { wordShare } from "./patterns.ts";

/** What a hint needs to know about one match. */
export type HintInput = {
  /** `<scanner>/<id>`. */
  ruleId: string;
  /** Capture group 1 (or the whole match) of the rule. */
  value: string;
  /** Offset of the match in the line. */
  index: number;
  line: string;
  /** Zero-based line number. */
  lineNo: number;
  lines: readonly string[];
};

// --- SHA-1 in a WebSocket handshake -----------------------------------------

/** RFC 6455's fixed GUID (`Sec-WebSocket-Accept = base64(sha1(key + GUID))`) or the handshake headers. */
export const WEBSOCKET_HANDSHAKE_RE = /258EAFA5-E914-47DA-95CA-C5AB0DC85B11|Sec-WebSocket-(?:Accept|Key)\b/i;
/** A line that defines a SHA-1 function (`local function sha1(`, `def sha1(`, `function sha1(`). */
export const SHA1_DEFINITION_RE = /\b(?:function|def|fn|func|sub)\s+sha-?1\s*\(|\bsha-?1\s*=\s*function\b/i;
/** How far (in lines) the SHA-1 call may sit from the handshake line. */
export const HANDSHAKE_WINDOW = 10;

function sha1InWebSocketHandshake(h: HintInput): string | undefined {
  if (!h.ruleId.startsWith("weak-crypto/") || !/sha-?1/i.test(h.ruleId)) return undefined;
  const handshakeLines = handshakeLinesOf(h.lines);
  if (handshakeLines.length === 0) return undefined;
  const near = handshakeLines.some((i) => Math.abs(i - h.lineNo) <= HANDSHAKE_WINDOW);
  if (!near && !SHA1_DEFINITION_RE.test(h.line)) return undefined;
  return "SHA-1 used for the WebSocket handshake: RFC 6455 requires SHA-1 for Sec-WebSocket-Accept, and it protects no secret";
}

/**
 * Handshake line numbers per file, computed once: the `lines` array is built
 * once per file by the built-in scan, so many SHA-1 matches in one file share
 * one scan of it instead of rescanning every line per match.
 */
const handshakeLineCache = new WeakMap<readonly string[], number[]>();

function handshakeLinesOf(lines: readonly string[]): number[] {
  const cached = handshakeLineCache.get(lines);
  if (cached) return cached;
  const found: number[] = [];
  for (let i = 0; i < lines.length; i++) if (WEBSOCKET_HANDSHAKE_RE.test(lines[i] as string)) found.push(i);
  handshakeLineCache.set(lines, found);
  return found;
}

// --- A DER public key (browser extension manifest `key`) --------------------

/**
 * Base64 prefixes of a DER SubjectPublicKeyInfo: RSA (long and short length
 * forms), EC P-256 and P-384, Ed25519. A private key (PKCS#1, PKCS#8) has a
 * different header (`MIIEvQIBADAN…`, `MIIEpAIBAAKC…`) and never matches.
 */
export const PUBLIC_KEY_PREFIX_RE =
  /^(?:MII[A-Za-z0-9+/]{2}jANBgkqhkiG9w0BAQEFAAOC|MIG[A-Za-z0-9+/]MA0GCSqGSIb3DQEBAQUAA4G|MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE|MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE|MCowBQYDK2VwAyEA)/;

function publicKey(h: HintInput): string | undefined {
  if (!(h.ruleId.startsWith("custom-patterns/long-base64-blob") || h.ruleId.startsWith("gitleaks-replacement/"))) return undefined;
  if (!PUBLIC_KEY_PREFIX_RE.test(h.value)) return undefined;
  return "the value is a DER-encoded public key (SubjectPublicKeyInfo, such as a browser extension manifest `key`), which is public by design";
}

// --- Storage-key prefixes ---------------------------------------------------

/**
 * A dotted / colon / slash / dash namespace that ends in its separator, built
 * from word-like segments: `app.settings.`, `myapp:cache:`. Linear: the
 * separators and the segment characters are disjoint classes.
 */
export const KEY_PREFIX_RE = /^[A-Za-z][A-Za-z0-9]*(?:[._:/-][A-Za-z][A-Za-z0-9]*)+[._:/-]$/;

function storageKeyPrefix(h: HintInput): string | undefined {
  if (h.ruleId !== "gitleaks-replacement/high-entropy-string-assignment") return undefined;
  if (!KEY_PREFIX_RE.test(h.value)) return undefined;
  const segments = h.value.split(/[._:/-]/).filter((s) => s.length > 0);
  // Every segment must read as words (`settings`, `llmChat`); a random token
  // split by dots (`aB3xK9pQ.zT7mN2`) does not.
  if (segments.length < 2 || !segments.every((s) => !/\d{3,}/.test(s) && wordShare(s) >= 0.7)) return undefined;
  return "the value is a storage or cache key prefix (a namespace ending in its separator), not a credential";
}

// --- Placeholder IPs in HTML inputs -----------------------------------------

/** `placeholder="…"` / `placeholder='…'` on one line; quotes are not nested, so this is linear. */
export const PLACEHOLDER_ATTR_RE = /\bplaceholder\s*=\s*(?:"[^"\n]*"|'[^'\n]*')/gi;

function placeholderIp(h: HintInput): string | undefined {
  if (!h.ruleId.startsWith("hardcoded-ip/")) return undefined;
  PLACEHOLDER_ATTR_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = PLACEHOLDER_ATTR_RE.exec(h.line)) !== null) {
    if (h.index >= m.index && h.index + h.value.length <= m.index + m[0].length) {
      return "the address is placeholder text in a form field (placeholder= attribute), shown as a hint and never used";
    }
  }
  return undefined;
}

const HINTS = [sha1InWebSocketHandshake, publicKey, storageKeyPrefix, placeholderIp];

/** The reason a built-in match is likely a false positive, or undefined. */
export function likelyFalsePositive(h: HintInput): string | undefined {
  for (const hint of HINTS) {
    const reason = hint(h);
    if (reason) return reason;
  }
  return undefined;
}
