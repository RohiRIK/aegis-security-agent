/**
 * Splits `--name=value` into `--name value`, so every value flag in every
 * command accepts both spellings. Only long flags (`--…`) are split, at the
 * first `=`; short flags and positionals are left as they are. A boolean flag
 * written with a value (`--json=true`) becomes `--json true`, and the parser
 * then rejects the stray `true` as an unexpected argument.
 */
export function expandEqualsFlags(args: readonly string[]): string[] {
  const out: string[] = [];
  for (const arg of args) {
    const eq = arg.indexOf("=");
    if (arg.startsWith("--") && eq > 2) {
      out.push(arg.slice(0, eq), arg.slice(eq + 1));
    } else {
      out.push(arg);
    }
  }
  return out;
}
