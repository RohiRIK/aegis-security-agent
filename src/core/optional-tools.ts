/**
 * Gitleaks and njsscan are optional: Aegis runs them when they are on PATH but
 * `aegis tools install` does not provision them (no sha256-pinned archive is
 * kept for them). The hint is per operating system: Homebrew only on macOS.
 */
export type OptionalTool = "gitleaks" | "njsscan";

export const OPTIONAL_TOOLS: readonly OptionalTool[] = ["gitleaks", "njsscan"];

export function optionalToolHint(tool: OptionalTool, platform: NodeJS.Platform = process.platform): string {
  if (tool === "njsscan") return "pipx install njsscan (or: uv tool install njsscan)";
  switch (platform) {
    case "darwin":
      return "brew install gitleaks";
    case "win32":
      return "scoop install gitleaks, or a release from https://github.com/gitleaks/gitleaks/releases";
    default:
      return "download a release binary from https://github.com/gitleaks/gitleaks/releases (or your distribution's gitleaks package)";
  }
}

/** The install hint shown on a skipped optional tool's row. */
export function optionalInstallHint(tool: OptionalTool, platform: NodeJS.Platform = process.platform): string {
  return `optional: ${optionalToolHint(tool, platform)} (not provisioned by aegis tools)`;
}
