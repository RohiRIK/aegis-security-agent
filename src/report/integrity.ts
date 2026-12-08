import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { assertPrivateDirectory } from "../lib/private-dir.ts";
import { parseReportDocument, type AegisReportDocument } from "./document.ts";

export const digest = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
export const isSegment = (value: string) => /^[A-Za-z0-9._-]{1,200}$/.test(value) && !value.startsWith(".");
export function splitRunRef(ref: string): [string, string, string] | null {
  const [repo, date, id, ...rest] = ref.split("/");
  return !rest.length && repo && date && id && isSegment(repo) && /^\d{4}-\d{2}-\d{2}$/.test(date) && isSegment(id) ? [repo, date, id] : null;
}

// The catalog root is selected by the operator. It and its descendants must
// remain private; this checksum does not defend against a same-user writer.
function privateOwner(mode: number, uid: number): boolean {
  return (mode & 0o077) === 0 && (typeof process.getuid !== "function" || uid === process.getuid());
}

/** Throws unless `path` is a private directory; the message names the folder and the mode it needs (0700). */
export async function privateDirectory(path: string): Promise<void> {
  await assertPrivateDirectory(path, "catalog directory");
}

async function boundedRead(path: string, limit: number, requirePrivate = true): Promise<Buffer> {
  const f = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const s = await f.stat();
    if (!s.isFile() || (requirePrivate && !privateOwner(s.mode, s.uid)) || s.size > limit) throw new Error("invalid catalog file");
    const data = Buffer.alloc(s.size + 1);
    let offset = 0;
    while (offset < data.length) {
      const { bytesRead } = await f.read(data, offset, data.length - offset, null);
      if (!bytesRead) break;
      offset += bytesRead;
    }
    if (offset !== s.size) throw new Error("catalog file size changed");
    return data.subarray(0, offset);
  } finally {
    await f.close();
  }
}

export type SavedEvidence = { status: "verified"; document: AegisReportDocument }
  | { status: "unverified" | "integrity-mismatch"; reason: string; document?: AegisReportDocument };

const MAX_REPORT_BYTES = 16 * 1024 * 1024;
function parseBytes(bytes: Uint8Array): AegisReportDocument {
  return parseReportDocument(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
}

/** Explicit imports are viewable, but never acquire local verification. */
export async function readExternalReport(path: string): Promise<AegisReportDocument> {
  return parseBytes(await boundedRead(path, MAX_REPORT_BYTES, false));
}

export async function readSavedEvidence(root: string, ref: string, viewLegacy = false): Promise<SavedEvidence> {
  const parts = splitRunRef(ref);
  if (!parts) return { status: "unverified", reason: "Invalid catalog run reference" };
  const [repo, date, id] = parts;
  try {
    await privateDirectory(root);
    for (let depth = 1; depth <= parts.length; depth++) await privateDirectory(join(root, ...parts.slice(0, depth)));
    const dir = join(root, ...parts);
    const metadata = await boundedRead(join(dir, "metadata.json"), 4096).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (metadata === null) {
      const reason = "No saved integrity metadata";
      return viewLegacy
        ? { status: "unverified", reason, document: parseBytes(await boundedRead(join(dir, "report.json"), MAX_REPORT_BYTES)) }
        : { status: "unverified", reason };
    }
    const meta: unknown = JSON.parse(metadata.toString("utf8"));
    if (!meta || typeof meta !== "object" || !("version" in meta) || meta.version !== 1 ||
        !("ref" in meta) || meta.ref !== `${repo}/${date}/${id}` || !("digest" in meta) ||
        typeof meta.digest !== "string" || !/^[a-f0-9]{64}$/.test(meta.digest)) {
      return { status: "unverified", reason: "Missing or invalid local integrity metadata" };
    }
    const bytes = await boundedRead(join(dir, "report.json"), MAX_REPORT_BYTES);
    if (digest(bytes) !== meta.digest) return { status: "integrity-mismatch", reason: "Saved report bytes changed" };
    return { status: "verified", document: parseBytes(bytes) };
  } catch {
    return { status: "unverified", reason: "Private, valid saved report and metadata are required" };
  }
}
