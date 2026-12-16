/** Aegis-owned staged profile. Target files may suggest a pack, never configure it. */
export const STAGED_PACKS = ["builtin-text", "npm-advisory"] as const;
export type StagedPack = typeof STAGED_PACKS[number];
export type PackCoverage = {
  id: StagedPack;
  required: boolean;
  status: "complete" | "incomplete" | "not-run";
  scope: "staged-text" | "staged-npm-dependency-metadata";
};

export function isStagedPack(value: string): value is StagedPack {
  return (STAGED_PACKS as readonly string[]).includes(value);
}

export function getStagedPackCoverage(
  paths: readonly string[],
  required: readonly StagedPack[],
  builtinComplete: boolean,
): PackCoverage[] {
  const coverage: PackCoverage[] = [{
    id: "builtin-text",
    required: true,
    status: builtinComplete ? "complete" : "incomplete",
    scope: "staged-text",
  }];
  const npmRequired = required.includes("npm-advisory");
  if (npmRequired || paths.some((path) => /(?:^|\/)(?:package\.json|package-lock\.json|npm-shrinkwrap\.json)$/.test(path))) {
    // Recognition only. The offline npm advisory adapter is not shipped yet.
    coverage.push({ id: "npm-advisory", required: npmRequired, status: "not-run",
      scope: "staged-npm-dependency-metadata" });
  }
  return coverage;
}

export function missingRequiredPacks(coverage: readonly PackCoverage[]): StagedPack[] {
  return coverage.filter((pack) => pack.required && pack.status !== "complete").map((pack) => pack.id);
}
