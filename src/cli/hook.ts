import { constants } from "node:fs";
import { access, chmod, link, lstat, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";

export const HOOK_HELP = [
  "Usage: aegis hook install --launcher /absolute/path/to/aegis",
  "Experimental: the check misses some secrets and can block commits that are fine.",
  "Use the launcher from a permanent Bun/npm install outside the repository.",
  "Existing hooks and configured core.hooksPath are left unchanged.",
].join("\n");
const quote = (value: string) => "'" + value.replaceAll("'", "'\"'\"'") + "'";
const outside = (root: string, file: string) => {
  const path = relative(root, file);
  return path === ".." || path.startsWith(".." + sep) || isAbsolute(path);
};

async function git(cwd: string, ...args: string[]) {
  const proc = Bun.spawn(["git", "--no-optional-locks", ...args], {
    cwd, env: { ...process.env }, stdout: "pipe", stderr: "ignore",
  });
  const [code, stdout] = await Promise.all([proc.exited, new Response(proc.stdout).text()]);
  return { code, stdout: stdout.replace(/\r?\n$/, "") };
}

/** Opt-in only, ordinary local checkout only. Never replaces existing file, symlink or hook policy. */
export async function installHook(cwd: string, launcherPath: string): Promise<void> {
  if (!isAbsolute(launcherPath)) throw new Error("The launcher path must be absolute.");
  if (["GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"].some((key) => process.env[key] !== undefined)) {
    throw new Error("Git directory/index overrides are not supported by the installer.");
  }
  const root = await realpath(cwd);
  const top = await git(root, "rev-parse", "--show-toplevel");
  const gitDir = await git(root, "rev-parse", "--absolute-git-dir");
  const dotGit = join(root, ".git");
  if (top.code || gitDir.code || await realpath(top.stdout) !== root ||
      await realpath(gitDir.stdout) !== dotGit || !(await lstat(dotGit)).isDirectory()) {
    throw new Error("Run from the root of a regular Git checkout.");
  }
  const configured = await git(root, "config", "--get", "core.hooksPath");
  if (configured.code !== 1) throw new Error("Git hook behavior is configured or could not be verified; no hook installed.");

  const directory = join(dotGit, "hooks");
  if (!(await lstat(directory)).isDirectory() || await realpath(directory) !== directory) {
    throw new Error("Expected a regular .git/hooks directory.");
  }
  const bun = await realpath(process.execPath);
  const launcher = await realpath(launcherPath);
  for (const path of [bun, launcher]) {
    if (!outside(root, path) || /[\r\n]/.test(path) || !(await lstat(path)).isFile()) {
      throw new Error("Use a permanent launcher and Bun runtime outside this checkout.");
    }
  }
  await access(bun, constants.X_OK);
  await access(launcher, constants.R_OK);
  const payload = "#!/bin/sh\n# Aegis managed pre-commit hook\nexec " +
    quote(bun) + " --no-env-file --config=/dev/null " + quote(launcher) + " check --staged\n";
  const temp = await mkdtemp(join(directory, ".aegis-hook-"));
  try {
    const candidate = join(temp, "pre-commit");
    await writeFile(candidate, payload, { flag: "wx", mode: 0o700 });
    await chmod(candidate, 0o700);
    try {
      // A hard link is atomic and refuses every existing destination, including a dangling symlink.
      await link(candidate, join(directory, "pre-commit"));
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") {
        throw new Error("A pre-commit hook already exists and was left unchanged.");
      }
      throw error;
    }
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}

export async function runHook(args: string[]): Promise<number> {
  if (args.length !== 3 || args[0] !== "install" || args[1] !== "--launcher" || !isAbsolute(args[2] ?? "")) {
    process.stderr.write(HOOK_HELP + "\n");
    return 2;
  }
  try {
    await installHook(process.cwd(), args[2]!);
    process.stdout.write("Installed Aegis pre-commit hook. Existing scan commands are unchanged.\n");
    return 0;
  } catch (error) {
    process.stderr.write("Aegis: " + (error instanceof Error ? error.message : String(error)) + "\n");
    return 3;
  }
}
