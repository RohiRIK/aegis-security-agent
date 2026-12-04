import { open, readdir } from "node:fs/promises";
import { join, relative, sep } from "node:path";

import { SEMGREP_CONFIGS } from "../lib/scanner.ts";
import { createPathExcluder, SKIP_DIRS } from "./builtin-scan.ts";

/**
 * Picks the Semgrep registry packs for a target from what it holds, so a Go or
 * Terraform repo gets Go / Terraform rules without every scan paying for every
 * pack. `SEMGREP_CONFIGS` is always passed; the packs below are added when a
 * matching file is found.
 */

/** Optional packs in the order they are passed (keeps argv and cache key stable). */
export const OPTIONAL_SEMGREP_PACKS = [
  "p/python",
  "p/golang",
  "p/java",
  "p/typescript",
  "p/dockerfile",
  "p/docker-compose",
  "p/kubernetes",
  "p/terraform",
] as const;

export type OptionalSemgrepPack = (typeof OPTIONAL_SEMGREP_PACKS)[number];

/** Walk limits: the detection must stay cheap on a monorepo. */
export type PackWalkLimits = {
  maxEntries: number;
  maxDepth: number;
  maxYamlSniffs: number;
  yamlSniffBytes: number;
};

export const PACK_WALK_LIMITS: Readonly<PackWalkLimits> = {
  /** Directory entries examined before the walk gives up. */
  maxEntries: 20_000,
  /** Directory depth below the root that is still walked. */
  maxDepth: 8,
  /** YAML files whose head is read to look for Kubernetes manifests. */
  maxYamlSniffs: 200,
  /** Bytes read from the head of each sniffed YAML file. */
  yamlSniffBytes: 4_096,
};

const EXTENSION_PACKS: Record<string, OptionalSemgrepPack> = {
  py: "p/python",
  go: "p/golang",
  java: "p/java",
  ts: "p/typescript",
  tsx: "p/typescript",
  mts: "p/typescript",
  cts: "p/typescript",
  tf: "p/terraform",
};

const COMPOSE_NAME = /^(?:docker-)?compose(?:[.-][\w.-]+)?\.ya?ml$/i;
const DOCKERFILE_NAME = /^(?:Dockerfile|Containerfile)(?:\..+)?$|\.dockerfile$/i;
/** A Kubernetes object: `apiVersion:` and `kind:` keys at the start of a line. */
const K8S_MANIFEST = /^apiVersion:\s*\S/m;
const K8S_KIND = /^kind:\s*\S/m;

/**
 * Packs implied by a file's name alone. A YAML file that may be a Kubernetes
 * manifest returns `"yaml"`: its head has to be read to decide. Pure.
 */
export function packForFileName(name: string): OptionalSemgrepPack | "yaml" | undefined {
  if (DOCKERFILE_NAME.test(name)) return "p/dockerfile";
  if (COMPOSE_NAME.test(name)) return "p/docker-compose";
  // A Helm chart's templates are Kubernetes manifests with Go templating that
  // the sniff below may not recognize; the chart file itself is unambiguous.
  if (name === "Chart.yaml" || name === "Chart.yml") return "p/kubernetes";
  if (name.endsWith(".d.ts")) return undefined; // declarations only: nothing to scan
  const dot = name.lastIndexOf(".");
  if (dot <= 0) return undefined;
  const ext = name.slice(dot + 1).toLowerCase();
  if (ext === "yaml" || ext === "yml") return "yaml";
  return EXTENSION_PACKS[ext];
}

/** True when the head of a YAML document looks like a Kubernetes object. Pure. */
export function looksLikeKubernetesManifest(head: string): boolean {
  return K8S_MANIFEST.test(head) && K8S_KIND.test(head);
}

async function readHead(path: string, bytes: number): Promise<string> {
  const handle = await open(path, "r");
  try {
    const buffer = Buffer.alloc(bytes);
    const { bytesRead } = await handle.read(buffer, 0, bytes, 0);
    return buffer.subarray(0, bytesRead).toString("utf8");
  } finally {
    await handle.close();
  }
}

export type PackDetectionOptions = {
  /** `exclude_paths` from `aegis-rules.json`: paths matching these are not looked at. */
  excludePaths?: string[];
  limits?: Partial<PackWalkLimits>;
};

/**
 * The optional packs whose files appear under `root`, in
 * `OPTIONAL_SEMGREP_PACKS` order. Breadth-first, bounded by
 * `PACK_WALK_LIMITS`, skips the same vendored / build directories as the
 * built-in scan (`SKIP_DIRS`) and `exclude_paths`, never follows symlinks, and
 * stops as soon as every pack is found. Never throws: unreadable entries are
 * skipped.
 */
export async function detectSemgrepPacks(root: string, options?: PackDetectionOptions): Promise<OptionalSemgrepPack[]> {
  const limits = { ...PACK_WALK_LIMITS, ...options?.limits };
  const isExcluded = createPathExcluder(root, options?.excludePaths ?? []);
  const found = new Set<OptionalSemgrepPack>();
  const queue: Array<{ dir: string; depth: number }> = [{ dir: root, depth: 0 }];
  let examined = 0;
  let sniffed = 0;

  walk: while (queue.length > 0) {
    const { dir, depth } = queue.shift()!;
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (++examined > limits.maxEntries) break walk;
      if (entry.isSymbolicLink()) continue;
      const full = join(dir, entry.name);
      const rel = relative(root, full).split(sep).join("/");
      if (isExcluded(rel)) continue;

      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name) && depth + 1 <= limits.maxDepth) queue.push({ dir: full, depth: depth + 1 });
        continue;
      }
      if (!entry.isFile()) continue;

      const pack = packForFileName(entry.name);
      if (pack === "yaml") {
        if (found.has("p/kubernetes") || sniffed >= limits.maxYamlSniffs) continue;
        sniffed++;
        try {
          if (looksLikeKubernetesManifest(await readHead(full, limits.yamlSniffBytes))) found.add("p/kubernetes");
        } catch {
          // unreadable — skip
        }
      } else if (pack) {
        found.add(pack);
      }
      if (found.size === OPTIONAL_SEMGREP_PACKS.length) break walk;
    }
  }

  return OPTIONAL_SEMGREP_PACKS.filter((pack) => found.has(pack));
}

/** Every pack to pass Semgrep for `root`: the base packs, then the detected ones. */
export async function semgrepPacksFor(root: string, options?: PackDetectionOptions): Promise<string[]> {
  return [...SEMGREP_CONFIGS, ...(await detectSemgrepPacks(root, options))];
}
