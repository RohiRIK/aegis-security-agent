import { chmod, lstat, mkdir, readdir } from "node:fs/promises";

/**
 * Private-directory checks shared by the catalog (`AEGIS_HOME`) and the tool
 * directory under it. A private directory is a real directory (not a symlink)
 * that the current user owns, with no group or other permission bits (0700).
 * The check is never relaxed; the only thing Aegis does on its own is create a
 * missing directory at 0700, or tighten an *empty* directory it is about to
 * use (a plain `mkdir` gives 0755 under the usual umask).
 */

function currentUid(): number | undefined {
  return typeof process.getuid === "function" ? process.getuid() : undefined;
}

/** `0o755` → `"0755"`. */
export function octalMode(mode: number): string {
  return (mode & 0o777).toString(8).padStart(4, "0");
}

/** Quotes a path for a copy-pasteable shell command. */
export function shellQuote(path: string): string {
  return /^[A-Za-z0-9_./~@%+=:,-]+$/.test(path) ? path : `'${path.replace(/'/g, "'\\''")}'`;
}

/**
 * Why `path` is not private, as a sentence that names the folder and the mode
 * it needs, or undefined when it is private.
 */
export function privateProblem(path: string, s: { mode: number; uid: number; isDirectory(): boolean; isSymbolicLink(): boolean }): string | undefined {
  if (s.isSymbolicLink()) return `${path} is a symlink; Aegis needs a real directory with mode 0700 there`;
  if (!s.isDirectory()) return `${path} is not a directory; Aegis needs a directory with mode 0700 there`;
  const uid = currentUid();
  if (uid !== undefined && s.uid !== uid) {
    return `${path} is owned by uid ${s.uid}, not by you (uid ${uid}); Aegis needs a directory you own with mode 0700`;
  }
  if ((s.mode & 0o077) !== 0) {
    return `${path} is not private (mode ${octalMode(s.mode)}); Aegis needs mode 0700. Fix it with: chmod 700 ${shellQuote(path)}`;
  }
  return undefined;
}

/** Throws a readable error unless `path` is a private directory. */
export async function assertPrivateDirectory(path: string, label = "catalog directory"): Promise<void> {
  const s = await lstat(path);
  const problem = privateProblem(path, s);
  if (problem) throw new Error(`${label} ${problem}`);
}

/**
 * Makes sure `path` exists as a private directory:
 * - missing: created (with any missing parents) at 0700;
 * - present, owned by the current user, empty, but group/other-accessible:
 *   tightened to 0700, and `onTightened` is told the old mode;
 * - anything else that is not private: an error naming the folder and the
 *   mode it needs. A non-empty directory is never chmod-ed: someone else may
 *   already have put files in it.
 */
export async function ensurePrivateDirectory(
  path: string,
  options?: { label?: string; onTightened?: (path: string, oldMode: string) => void },
): Promise<void> {
  const label = options?.label ?? "catalog directory";
  const created = await mkdir(path, { recursive: true, mode: 0o700 });
  if (created !== undefined) {
    // umask can only remove bits from 0700; make the leaf exactly 0700.
    await chmod(path, 0o700);
  }
  const s = await lstat(path);
  const uid = currentUid();
  const fixable = s.isDirectory() && !s.isSymbolicLink() && (uid === undefined || s.uid === uid) && (s.mode & 0o077) !== 0;
  if (fixable && (await readdir(path)).length === 0) {
    const oldMode = octalMode(s.mode);
    await chmod(path, 0o700);
    // Re-check after the chmod: an entry created in between means another
    // user could reach it, so the directory is reported instead of used.
    if ((await readdir(path)).length !== 0) {
      throw new Error(`${label} ${path} changed while Aegis was making it private; check who else can write to it`);
    }
    options?.onTightened?.(path, oldMode);
  }
  await assertPrivateDirectory(path, label);
}
