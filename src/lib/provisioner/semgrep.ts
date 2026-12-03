import { isPythonToolAvailable, provisionPythonTool } from "./python-tool.ts";
import type { ProvisionResult } from "./types.ts";

/** Semgrep is a python tool; these wrappers keep the original API. */
export function isSemgrepAvailable(): ReturnType<typeof isPythonToolAvailable> {
  return isPythonToolAvailable("semgrep");
}

export function provisionSemgrep(version: string): Promise<ProvisionResult> {
  return provisionPythonTool("semgrep", version);
}
