export type SarifLevel = "error" | "warning" | "note" | "none";

export type SarifLocation = {
  physicalLocation: {
    /** Repo-relative `uri` with `uriBaseId: "%SRCROOT%"`; a path outside the scan root stays absolute without a base. */
    artifactLocation: { uri: string; uriBaseId?: string };
    region?: { startLine: number; endLine?: number };
  };
};

export type SarifResult = {
  ruleId: string;
  level: SarifLevel;
  message: { text: string };
  locations?: SarifLocation[];
  fingerprints?: Record<string, string>;
  /** What GitHub code scanning uses to match an alert between uploads. */
  partialFingerprints?: Record<string, string>;
  properties?: Record<string, unknown>;
};

export type SarifReportingDescriptor = {
  id: string;
  shortDescription?: { text: string };
  defaultConfiguration?: { level: SarifLevel };
  /** Remediation guidance — rendered by GitHub code scanning as rule help. */
  help?: { text: string };
  /**
   * `tags` carries CWE ids and OWASP labels so code-scanning UIs can filter on them;
   * `security-severity` (0.0–10.0, as a string) is GitHub's way to show
   * critical vs high, which SARIF `level` cannot express.
   */
  properties?: { tags?: string[]; "security-severity"?: string };
};

export type SarifToolComponent = {
  name: string;
  /** Present when the tool's version is semver (always for Aegis's built-ins). */
  semanticVersion?: string;
  /** The tool's version as it reported it. */
  version?: string;
  informationUri?: string;
  rules: SarifReportingDescriptor[];
  properties?: Record<string, unknown>;
};

export type SarifTool = {
  driver: SarifToolComponent;
};

export type SarifNotification = {
  level: SarifLevel;
  message: { text: string };
};

export type SarifInvocation = {
  executionSuccessful: boolean;
  startTimeUtc?: string;
  endTimeUtc?: string;
  /** Tool crash/timeout text, or its own warnings (e.g. files it could only partly parse). */
  toolExecutionNotifications?: SarifNotification[];
  properties?: Record<string, unknown>;
};

export type SarifRun = {
  tool: SarifTool;
  results: SarifResult[];
  invocations?: SarifInvocation[];
};

export type SarifLog = {
  $schema: string;
  version: "2.1.0";
  runs: SarifRun[];
};
