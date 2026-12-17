import { createHash } from "node:crypto";

export type NpmLockInput = {
  path: string;
  gitObject: string;
  sha256: string;
} & (
  | { shape: "v3-root-entry"; packageEntries: number }
  | { shape: "unsupported"; reason: "invalid-json" | "unsupported-lockfile-shape" }
);

export const isNpmLockPath = (path: string): boolean =>
  /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json)$/.test(path);

export const sha256 = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/** Shape recognition and evidence only. No installs, package resolution, or advisory findings. */
export function describeStagedNpmLock(path: string, gitObject: string, bytes: Uint8Array, utf8: string): NpmLockInput {
  const source = { path, gitObject, sha256: sha256(bytes) };
  let doc: unknown;
  try {
    doc = JSON.parse(utf8);
  } catch {
    return { ...source, shape: "unsupported", reason: "invalid-json" };
  }
  if (!isRecord(doc) || doc.lockfileVersion !== 3 || !isRecord(doc.packages) ||
      !Object.hasOwn(doc.packages, "") || !isRecord(doc.packages[""])) {
    return { ...source, shape: "unsupported", reason: "unsupported-lockfile-shape" };
  }
  return { ...source, shape: "v3-root-entry", packageEntries: Object.keys(doc.packages).length - 1 };
}

const DAY = 24 * 60 * 60 * 1000;
const MAX_MANIFEST = 4096;
const MAX_PAYLOAD = 32 * 1024 * 1024;
const DIGEST = /^[a-f0-9]{64}$/;

export type OfflineCacheCheck =
  | { ok: true; manifestSha256: string; payloadSha256: string; expiresAtMs: number }
  | { ok: false; reason: "invalid-manifest" | "untrusted-manifest" | "stale-or-future" | "payload-mismatch" };

/**
 * Validate prepared offline cache bytes. The manifest digest MUST come from
 * independently authenticated operator-owned configuration, never the target
 * project or the cache itself. This does not check advisory contents or run an engine.
 */
export function verifyOfflineNpmCache(
  manifestBytes: Uint8Array, payload: Uint8Array, trustedManifestSha256: string, nowMs: number,
): OfflineCacheCheck {
  if (manifestBytes.length === 0 || manifestBytes.length > MAX_MANIFEST || !Number.isSafeInteger(nowMs)) {
    return { ok: false, reason: "invalid-manifest" };
  }
  const manifestSha256 = sha256(manifestBytes);
  if (!DIGEST.test(trustedManifestSha256) || manifestSha256 !== trustedManifestSha256) {
    return { ok: false, reason: "untrusted-manifest" };
  }
  let manifest: unknown;
  try {
    manifest = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(manifestBytes));
  } catch {
    return { ok: false, reason: "invalid-manifest" };
  }
  if (!isRecord(manifest) || manifest.schema !== "aegis/offline-npm-cache-v1" ||
      typeof manifest.payloadSha256 !== "string" || !DIGEST.test(manifest.payloadSha256) ||
      typeof manifest.payloadBytes !== "number" || !Number.isSafeInteger(manifest.payloadBytes) ||
      manifest.payloadBytes <= 0 || manifest.payloadBytes > MAX_PAYLOAD ||
      typeof manifest.preparedAtMs !== "number" || !Number.isSafeInteger(manifest.preparedAtMs) ||
      typeof manifest.expiresAtMs !== "number" || !Number.isSafeInteger(manifest.expiresAtMs)) {
    return { ok: false, reason: "invalid-manifest" };
  }
  if (manifest.preparedAtMs > nowMs || manifest.expiresAtMs <= nowMs ||
      manifest.expiresAtMs <= manifest.preparedAtMs || manifest.expiresAtMs - manifest.preparedAtMs > 7 * DAY) {
    return { ok: false, reason: "stale-or-future" };
  }
  if (payload.length !== manifest.payloadBytes || sha256(payload) !== manifest.payloadSha256) {
    return { ok: false, reason: "payload-mismatch" };
  }
  return { ok: true, manifestSha256, payloadSha256: manifest.payloadSha256, expiresAtMs: manifest.expiresAtMs };
}
