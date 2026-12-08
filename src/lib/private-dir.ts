import { chmod, lstat, mkdir, readdir } from "node:fs/promises";
import { join } from "node:path";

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
  if (s.isSymbolicLink()) {
    return `${path} is a symlink; Aegis needs a real directory with mode 0700 there. Fix it by pointing AEGIS_HOME at the real directory (AEGIS_HOME=$(realpath ${shellQuote(path)})) or by replacing the link with a directory`;
  }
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
 * - present, owned by the current user, but group/other-accessible, and
 *   empty (or holding only the Aegis-owned entries named in
 *   `aegisOwnedEntries`, when neither the directory nor those entries are
 *   group/other-writable): tightened to 0700, and `onTightened` is told the
 *   old mode;
 * - anything else that is not private: an error naming the folder and the
 *   mode it needs. A directory with unknown entries is never chmod-ed:
 *   someone else may already have put files in it.
 */
export async function ensurePrivateDirectory(
  path: string,
  options?: {
    label?: string;
    onTightened?: (path: string, oldMode: string) => void;
    /**
     * Names of Aegis-owned directories (e.g. `bin`) that may sit in a
     * non-private directory and still let Aegis tighten it. Each must be a
     * real directory (not a symlink) owned by the current user and not
     * group/other-writable, and the directory itself must not be
     * group/other-writable either (otherwise someone else could have put
     * things there); the entries themselves are not chmod-ed.
     */
    aegisOwnedEntries?: readonly string[];
  },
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
  const owned = options?.aegisOwnedEntries ?? [];
  if (fixable && (await tightenAllowed(path, s.mode, owned))) {
    const oldMode = octalMode(s.mode);
    await chmod(path, 0o700);
    // Re-check after the chmod: an entry created in between means another
    // user could reach it, so the directory is reported instead of used.
    if (!(await tightenAllowed(path, s.mode, owned))) {
      throw new Error(`${label} ${path} changed while Aegis was making it private; check who else can write to it`);
    }
    options?.onTightened?.(path, oldMode);
  }
  await assertPrivateDirectory(path, label);
}

/** True when every entry of `dir` is one of `owned`: a real directory owned by the current user and not group/other-writable. */
async function onlyOwnedEntries(dir: string, owned: readonly string[]): Promise<boolean> {
  const names = await readdir(dir);
  const uid = currentUid();
  for (const name of names) {
    if (!owned.includes(name)) return false;
    const s = await lstat(join(dir, name));
    if (!s.isDirectory() || s.isSymbolicLink() || (uid !== undefined && s.uid !== uid) || writableByOthers(s.mode)) return false;
  }
  return true;
}

const writableByOthers = (mode: number) => (mode & 0o022) !== 0;

/**
 * Whether a group/other-accessible directory may be tightened: it is empty,
 * or it holds only Aegis-owned entries and neither it nor they are writable
 * by group or others.
 */
async function tightenAllowed(dir: string, mode: number, owned: readonly string[]): Promise<boolean> {
  if ((await readdir(dir)).length === 0) return true;
  if (owned.length === 0 || writableByOthers(mode)) return false;
  return onlyOwnedEntries(dir, owned);
}
