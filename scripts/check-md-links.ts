#!/usr/bin/env bun
/**
 * Check that relative markdown links and image srcs resolve to existing files.
 * External http(s) and mailto links are skipped. Anchors are checked loosely:
 * the target file must exist; missing heading anchors are reported as warnings
 * and do not fail the run.
 */
import { readdir, readFile, stat } from "node:fs/promises";
import { dirname, join, normalize, resolve } from "node:path";

const ROOT = resolve(import.meta.dir, "..");
const SKIP_DIRS = new Set(["node_modules", "dist", ".git", ".aegis"]);

async function walk(dir: string, acc: string[] = []): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) await walk(full, acc);
    else if (entry.name.endsWith(".md")) acc.push(full);
  }
  return acc;
}

function headingSlug(heading: string): string {
  return heading
    .trim()
    .toLowerCase()
    .replace(/[`*_]/g, "")
    .replace(/[^\p{L}\p{N}\s-]/gu, "")
    .replace(/\s+/g, "-");
}

async function headings(file: string): Promise<Set<string>> {
  const text = await readFile(file, "utf8");
  const set = new Set<string>();
  for (const line of text.split("\n")) {
    const m = /^(#{1,6})\s+(.+)$/.exec(line);
    if (m) set.add(headingSlug(m[2]));
  }
  return set;
}

const LINK_RE = /!\[[^\]]*]\(([^)]+)\)|\[[^\]]*]\(([^)]+)\)|<img\b[^>]*\bsrc="([^"]+)"/g;

const files = await walk(ROOT);
let failures = 0;
let warnings = 0;
const headingCache = new Map<string, Set<string>>();

for (const file of files) {
  const text = await readFile(file, "utf8");
  const relFile = file.slice(ROOT.length + 1);
  for (const match of text.matchAll(LINK_RE)) {
    const raw = (match[1] ?? match[2] ?? match[3] ?? "").trim();
    if (!raw) continue;
    const href = raw.split(/\s+/)[0]?.replace(/^<|>$/g, "") ?? "";
    if (!href || href.startsWith("#")) continue;
    if (/^(https?:|mailto:|data:)/i.test(href)) continue;
    const [pathPart, anchor] = href.split("#");
    if (!pathPart) continue;
    const target = normalize(resolve(dirname(file), pathPart));
    if (target !== ROOT && !target.startsWith(ROOT + "/")) {
      console.error(`FAIL  ${relFile}: link escapes repo: ${href}`);
      failures++;
      continue;
    }
    try {
      await stat(target);
    } catch {
      console.error(`FAIL  ${relFile}: broken link ${href}`);
      failures++;
      continue;
    }
    if (anchor && target.endsWith(".md")) {
      let slugs = headingCache.get(target);
      if (!slugs) {
        slugs = await headings(target);
        headingCache.set(target, slugs);
      }
      if (!slugs.has(anchor.toLowerCase())) {
        console.warn(`WARN  ${relFile}: anchor not found ${href}`);
        warnings++;
      }
    }
  }
}

console.log(`Checked ${files.length} markdown files: ${failures} broken link(s), ${warnings} missing anchor(s).`);
if (failures > 0) process.exit(1);
