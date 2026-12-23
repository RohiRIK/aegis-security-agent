import { readFile, realpath, stat } from "node:fs/promises";
import { join, relative, sep } from "node:path";

/** Largest repo file Aegis reads as a manifest, ignore list or config. */
export const MAX_REPO_FILE_BYTES = 2_000_000;

/**
 * Reads a text file that belongs to a scanned repository. The repo is
 * untrusted, so the path is resolved first: a symlink that leaves `root`, a
 * device or FIFO (`package.json -> /dev/zero` never ends) and an oversized file
 * are all refused before a byte is read. A missing file throws `ENOENT`.
 */
export async function readRepoFile(root: string, path: string, maxBytes = MAX_REPO_FILE_BYTES): Promise<string> {
  const [realRoot, real] = await Promise.all([realpath(root), realpath(join(root, path))]);
  const rel = relative(realRoot, real);
  if (rel === ".." || rel.startsWith(`..${sep}`)) throw new Error(`${path} points outside the scanned directory`);
  const info = await stat(real);
  if (!info.isFile()) throw new Error(`${path} is not a regular file`);
  if (info.size > maxBytes) throw new Error(`${path} is larger than ${maxBytes} bytes`);
  return await readFile(real, "utf8");
}
