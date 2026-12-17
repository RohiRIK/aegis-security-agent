import { expect, test } from "bun:test";
import { sha256, verifyOfflineNpmCache } from "./staged-npm-evidence.ts";

const now = Date.UTC(2026, 11, 17);
const data = new TextEncoder().encode("synthetic advisory payload; not for scanner use");
function envelope(override: Record<string, unknown> = {}) {
  return new TextEncoder().encode(JSON.stringify({
    schema: "aegis/offline-npm-cache-v1", payloadSha256: sha256(data),
    payloadBytes: data.length, preparedAtMs: now - 1000, expiresAtMs: now + 1000, ...override,
  }));
}

test("requires a trusted manifest pin and matching prepared bytes", () => {
  const bytes = envelope();
  expect(verifyOfflineNpmCache(bytes, data, sha256(bytes), now)).toMatchObject({ ok: true, payloadSha256: sha256(data) });
  expect(verifyOfflineNpmCache(bytes, data, "", now)).toEqual({ ok: false, reason: "untrusted-manifest" });
  const different = Uint8Array.from(data);
  different[0] = 0;
  expect(verifyOfflineNpmCache(bytes, different, sha256(bytes), now)).toEqual({ ok: false, reason: "payload-mismatch" });
  const changedExpiry = envelope({ expiresAtMs: now + 2000 });
  expect(verifyOfflineNpmCache(changedExpiry, data, sha256(bytes), now)).toEqual({ ok: false, reason: "untrusted-manifest" });
});

test("rejects stale, future, and overlong cache validity", () => {
  for (const bytes of [
    envelope({ expiresAtMs: now }), envelope({ preparedAtMs: now + 1 }),
    envelope({ expiresAtMs: now + 8 * 24 * 60 * 60 * 1000 }),
  ]) {
    expect(verifyOfflineNpmCache(bytes, data, sha256(bytes), now)).toEqual({ ok: false, reason: "stale-or-future" });
  }
});

test("rejects version or byte budget outside the contract", () => {
  for (const bytes of [envelope({ schema: "other" }), envelope({ payloadBytes: 33 * 1024 * 1024 })]) {
    expect(verifyOfflineNpmCache(bytes, data, sha256(bytes), now)).toEqual({ ok: false, reason: "invalid-manifest" });
  }
});
