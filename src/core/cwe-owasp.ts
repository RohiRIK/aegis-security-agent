import type { NormalizedFinding } from "./findings.ts";
import { OWASP_2021 } from "./rule-taxonomy.ts";

/**
 * CWE → OWASP Top 10:2021, from the "List of Mapped CWEs" on each category's
 * page at owasp.org/Top10/2021. In the 2021 list every CWE belongs to exactly
 * one category (`cwe-owasp.test.ts` checks that this transcription keeps it so).
 *
 * Used to label findings from tools that report a CWE but no OWASP category
 * (Trivy, njsscan, zizmor, and any built-in rule the taxonomy leaves without
 * one). A finding that already carries OWASP labels (Semgrep metadata, the
 * built-in taxonomy) keeps its own.
 */
const OWASP_2021_CWES: Record<keyof typeof OWASP_2021, number[]> = {
  A01: [
    22, 23, 35, 59, 200, 201, 219, 264, 275, 276, 284, 285, 352, 359, 377, 402, 425, 441, 497, 538, 540, 548, 552,
    566, 601, 639, 651, 668, 706, 862, 863, 913, 922, 1275,
  ],
  A02: [
    261, 296, 310, 319, 321, 322, 323, 324, 325, 326, 327, 328, 329, 330, 331, 335, 336, 337, 338, 340, 347, 523,
    720, 757, 759, 760, 780, 818, 916,
  ],
  A03: [
    20, 74, 75, 77, 78, 79, 80, 83, 87, 88, 89, 90, 91, 93, 94, 95, 96, 97, 98, 99, 100, 113, 116, 138, 184, 470,
    471, 564, 610, 643, 644, 652, 917,
  ],
  A04: [
    73, 183, 209, 213, 235, 256, 257, 266, 269, 280, 311, 312, 313, 316, 419, 430, 434, 444, 451, 472, 501, 522,
    525, 539, 579, 598, 602, 642, 646, 650, 653, 656, 657, 799, 807, 840, 841, 927, 1021, 1173,
  ],
  A05: [2, 11, 13, 15, 16, 260, 315, 520, 526, 537, 541, 547, 611, 614, 756, 776, 942, 1004, 1032, 1174],
  A06: [937, 1035, 1104],
  A07: [
    255, 259, 287, 288, 290, 294, 295, 297, 300, 302, 304, 306, 307, 346, 384, 521, 613, 620, 640, 798, 940, 1216,
  ],
  A08: [345, 353, 426, 494, 502, 565, 784, 829, 830, 915],
  A09: [117, 223, 532, 778],
  A10: [918],
};

/** `CWE-<n>` → OWASP Top 10:2021 label (Semgrep's format). */
export const CWE_TO_OWASP_2021: ReadonlyMap<string, string> = new Map(
  (Object.entries(OWASP_2021_CWES) as [keyof typeof OWASP_2021, number[]][]).flatMap(([category, ids]) =>
    ids.map((id) => [`CWE-${id}`, OWASP_2021[category]] as const),
  ),
);

/** OWASP Top 10:2021 labels for a list of CWE ids, de-duplicated, in CWE order. */
export function owaspForCwes(cwes: readonly string[]): string[] {
  const out: string[] = [];
  for (const cwe of cwes) {
    const label = CWE_TO_OWASP_2021.get(cwe.toUpperCase());
    if (label && !out.includes(label)) out.push(label);
  }
  return out;
}

/** A dependency finding: a vulnerable package version reported by Trivy. */
function isVulnerableDependency(finding: NormalizedFinding): boolean {
  return finding.scanner === "trivy" && finding.packageName !== undefined;
}

/**
 * Fills `owasp` for a finding that has none. A vulnerable dependency (Trivy)
 * is A06 (Vulnerable and Outdated Components) first, then the categories of
 * its advisory's CWEs; anything else gets the categories of its CWEs. A
 * finding that already has OWASP labels, or ends up with none, is returned
 * unchanged.
 */
export function withOwaspFromCwe(finding: NormalizedFinding): NormalizedFinding {
  if (finding.owasp && finding.owasp.length > 0) return finding;
  const labels = owaspForCwes(finding.cwe ?? []);
  if (isVulnerableDependency(finding) && !labels.includes(OWASP_2021.A06)) labels.unshift(OWASP_2021.A06);
  return labels.length > 0 ? { ...finding, owasp: labels } : finding;
}
