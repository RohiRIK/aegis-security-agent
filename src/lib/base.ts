/**
 * Environment defaults every child process gets unless the user's environment
 * already sets the variable. `SEMGREP_ENABLE_VERSION_CHECK=0` stops Semgrep from
 * asking semgrep.dev for a newer release on every `semgrep --version` and
 * `semgrep scan`: where that host is slow or blocked, the check alone held each
 * call ~98 s. It does not stop the rule-pack download a scan needs.
 */
export const TOOL_ENV_DEFAULTS: Readonly<Record<string, string>> = {
  SEMGREP_ENABLE_VERSION_CHECK: "0",
};

/**
 * The environment for a child process: {@link TOOL_ENV_DEFAULTS}, then the
 * current environment, then `extraEnv`; unset values are dropped. Bun.spawn
 * without `env` does not see later edits to process.env, so pass this explicitly.
 */
export function buildEnv(extraEnv?: Record<string, string | undefined>): Record<string, string> {
  const merged = { ...TOOL_ENV_DEFAULTS, ...process.env, ...extraEnv };
  const env: Record<string, string> = {};

  for (const [key, value] of Object.entries(merged)) {
    if (typeof value === "string") {
      env[key] = value;
    }
  }

  return env;
}
