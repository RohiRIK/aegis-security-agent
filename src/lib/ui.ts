const ESC = "\x1b[";
const RESET = "\x1b[0m";

/**
 * Whether to emit ANSI colour codes. Follows the common conventions:
 * `NO_COLOR` (any non-empty value) turns colour off, `FORCE_COLOR` (anything
 * but `0` or empty) turns it on, and otherwise colour is used only when stdout
 * is a terminal. Agents, CI logs and pipes then get plain text.
 * Evaluated on every call so tests (and callers) can change the environment.
 */
export function colorEnabled(): boolean {
  const noColor = process.env.NO_COLOR;
  if (noColor !== undefined && noColor !== "") return false;
  const force = process.env.FORCE_COLOR;
  if (force !== undefined && force !== "" && force !== "0") return true;
  return process.stdout.isTTY === true;
}

const paint = (open: string) => (s: string) => (colorEnabled() ? `${open}${s}${RESET}` : s);

export const c = {
  bold: paint("\x1b[1m"),
  dim: paint("\x1b[2m"),
  green: paint(`${ESC}32m`),
  red: paint(`${ESC}31m`),
  yellow: paint(`${ESC}33m`),
  cyan: paint(`${ESC}36m`),
  white: paint(`${ESC}97m`),
  gray: paint(`${ESC}90m`),
  bgRed: paint(`${ESC}41m`),
};

export const icon = {
  get pass() { return c.green("✓"); },
  get fail() { return c.red("✗"); },
  get warn() { return c.yellow("⚠"); },
  get info() { return c.cyan("›"); },
  shield: "🛡",
  lock: "🔒",
  fire: "🔥",
};

/**
 * Write a whole document to stdout and wait until the pipe has taken it.
 * The CLI ends with process.exit(), which drops whatever a pipe has not read
 * yet: a bare write cut piped reports (`aegis report -f sarif | jq`) off at 128 KB.
 */
export async function writeStdout(text: string, stream: NodeJS.WriteStream = process.stdout): Promise<void> {
  if (stream.write(text)) return;
  await new Promise<void>((resolve) => stream.once("drain", () => resolve()));
}

export function println(text = ""): void {
  process.stdout.write(`${text}\n`);
}

export function printHeader(): void {
  println();
  println(`  ${icon.shield}  ${c.bold(c.white("Aegis"))} ${c.dim("· AI-Agent Security")}`);
  println(c.dim("  ─────────────────────────────────────"));
  println();
}
