import { constants } from "node:fs";
import { open } from "node:fs/promises";
import { createHash } from "node:crypto";
import { join } from "node:path";
import { runGit, type GitRevision } from "../lib/git.ts";
import { npmLock, npmSnapshot, type NpmEvidence } from "../report/npm-evidence.ts";
import { digest } from "../report/integrity.ts";

/** Capture only a small regular root lockfile whose bytes match the tracked blob. */
export async function captureNpmEvidence(dir: string, revision: GitRevision | null): Promise<NpmEvidence | undefined> {
  if (!revision || revision.dirty || !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(revision.sha)) return;
  try {
    const prefix = await runGit(["-C", dir, "rev-parse", "--show-prefix"]);
    if (prefix.exitCode !== 0 || prefix.stdout.trim() !== "") return;
    const tree = await runGit(["-C", dir, "ls-tree", revision.sha, "--", npmLock]);
    const blob = /^100(?:644|755) blob ([a-f0-9]+)\tpackage-lock\.json\s*$/.exec(tree.stdout)?.[1];
    if (tree.exitCode !== 0 || blob?.length !== revision.sha.length) return;
    const file = await open(join(dir, npmLock), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    let bytes: Buffer;
    try {
      const info = await file.stat();
      if (!info.isFile() || info.size > 4 * 1024 * 1024) return;
      const buf = Buffer.alloc(info.size + 1);
      let offset = 0;
      while (offset < buf.length) {
        const { bytesRead } = await file.read(buf, offset, buf.length - offset, null);
        if (!bytesRead) break;
        offset += bytesRead;
      }
      if (offset !== info.size) return;
      bytes = buf.subarray(0, offset);
    } finally { await file.close(); }
    const actual = createHash(blob.length === 40 ? "sha1" : "sha256").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
    if (actual !== blob) return;
    const packages = npmSnapshot(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes)));
    return packages && { revision: revision.sha, digest: digest(bytes), packages };
  } catch { return undefined; }
}
