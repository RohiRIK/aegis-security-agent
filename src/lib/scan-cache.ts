import { lstat, readdir, realpath, unlink } from "node:fs/promises";
import { join } from "node:path";

/** Where Aegis 0.x kept raw scanner stdout, relative to the working directory. */
export const CACHE_DIR = ".aegis/scan-cache";

/**
 * Deletes the raw-stdout cache Aegis 0.x left under `cwd`. Those entries can
 * hold source snippets and secrets; nothing reads or writes them any more.
 *
 * `cwd` is often the untrusted repo being scanned, so the cache directory must
 * really be there: when `.aegis` or `scan-cache` is a symlink nothing is
 * deleted, because the files would belong to another directory.
 */
export async function purgeLegacyCache(cwd: string): Promise<number> {
  const cacheDir = join(cwd, CACHE_DIR);
  let names: string[];
  try {
    if ((await realpath(cacheDir)) !== join(await realpath(cwd), CACHE_DIR)) return 0;
    if (!(await lstat(cacheDir)).isDirectory()) return 0;
    names = await readdir(cacheDir);
  } catch {
    return 0; // no cache directory: nothing to purge
  }

  let removed = 0;
  for (const name of names) {
    if (!name.endsWith(".json")) continue;
    try {
      await unlink(join(cacheDir, name));
      removed += 1;
    } catch {
      // already gone or not ours to remove
    }
  }
  return removed;
}
