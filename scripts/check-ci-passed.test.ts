import { describe, expect, test } from "bun:test";
import { join } from "node:path";
import { findProblems, WORKFLOWS } from "./check-ci-passed.ts";

const SHA = "a".repeat(40);
const [CI, DOCS, CODEQL] = WORKFLOWS.map((w) => w.path) as [string, string, string];

interface Job {
  name: string;
  status: string;
  conclusion: string | null;
}

const job = (name: string, conclusion: string | null = "success", status = "completed"): Job => ({ name, status, conclusion });
const run = (id: number, path: string, extra: object = {}) => ({
  id,
  path,
  name: path === CODEQL ? "Push on main" : "any",
  event: path === CODEQL ? "dynamic" : "push",
  head_sha: SHA,
  head_branch: "main",
  run_number: id,
  status: "completed",
  conclusion: "success",
  ...extra,
});

const ciJobs = (WORKFLOWS[0]?.jobs ?? []).map((name) => job(name));
const greenRuns = [run(1, CI), run(2, DOCS), run(3, CODEQL)];
const greenJobs: Record<number, Job[]> = { 1: ciJobs, 2: [job("docs-sync")], 3: [job("Analyze (actions)")] };
const withJob = (changed: Job) => ({ ...greenJobs, 1: ciJobs.map((j) => (j.name === changed.name ? changed : j)) });

function check(runs: object[], jobs: Record<number, Job[]>, totalRuns = runs.length): Promise<string[]> {
  return findProblems(
    async (path) => {
      const id = /\/runs\/(\d+)\/jobs\?filter=latest&/.exec(path)?.[1];
      if (id === undefined) return { total_count: totalRuns, workflow_runs: runs };
      const list = jobs[Number(id)] ?? [];
      return { total_count: list.length, jobs: list };
    },
    "owner/repo",
    SHA,
  );
}

describe("findProblems", () => {
  test("passes when every job passed", async () => {
    expect(await check(greenRuns, greenJobs)).toEqual([]);
  });

  test.each(["failure", "cancelled", "skipped", "timed_out"])("names a job that ended as %s", async (conclusion) => {
    expect(await check(greenRuns, withJob(job("Real scanners", conclusion)))).toEqual([`Real scanners: ${conclusion} (run 1)`]);
  });

  test.each(["in_progress", "queued"])("names a job that is %s", async (status) => {
    expect(await check(greenRuns, withJob(job("test", null, status)))).toEqual([`test: still running (${status}) (run 1)`]);
  });

  test("names a job that is missing", async () => {
    const jobs = { ...greenJobs, 1: ciJobs.filter((j) => j.name !== "test") };
    expect(await check(greenRuns, jobs)).toEqual(["test: missing (run 1)"]);
  });

  test("a job that is not listed must pass too", async () => {
    const jobs = { ...greenJobs, 3: [job("Analyze (actions)", "failure")] };
    expect(await check(greenRuns, jobs)).toEqual(["Analyze (actions): failure (run 3)"]);
  });

  test("a run that has not finished stops the release even if its jobs so far passed", async () => {
    const runs = [run(1, CI, { status: "in_progress", conclusion: null }), ...greenRuns.slice(1)];
    expect(await check(runs, greenJobs)).toEqual([`${CI}: still running (in_progress) (run 1)`]);
  });

  test("each workflow needs a run", async () => {
    expect(await check([], {})).toEqual(WORKFLOWS.map((w) => `${w.path}: missing, no run for the push to main`));
  });

  test.each([
    ["a pull request", { event: "pull_request" }],
    ["another branch", { head_branch: "dev" }],
    ["another commit", { head_sha: "b".repeat(40) }],
  ])("a run for %s does not count", async (_name, extra) => {
    const runs = [run(1, CI, extra), ...greenRuns.slice(1)];
    expect(await check(runs, greenJobs)).toEqual([`${CI}: missing, no run for the push to main`]);
  });

  test("a CodeQL run for a pull request does not count", async () => {
    const runs = [...greenRuns.slice(0, 2), run(3, CODEQL, { name: "PR #1" })];
    expect(await check(runs, greenJobs)).toEqual([`${CODEQL}: missing, no run for the push to main`]);
  });

  test("the newest run wins, whatever the order", async () => {
    const jobs = { ...greenJobs, 9: ciJobs.map((j) => job(j.name, "failure")) };
    const older = run(9, CI, { run_number: 0, conclusion: "failure" });
    expect(await check([older, ...greenRuns], jobs)).toEqual([]);
    expect(await check([...greenRuns, older], jobs)).toEqual([]);
  });

  test("an incomplete list of runs is an error, not a pass", async () => {
    await expect(check(greenRuns, greenJobs, 101)).rejects.toThrow("Too many workflow runs");
  });
});

interface WorkflowFile {
  jobs: Record<
    string,
    {
      name?: string;
      if?: string;
      needs?: string;
      permissions?: Record<string, string>;
      strategy?: { matrix?: Record<string, string[]> };
    }
  >;
}

const readWorkflow = async (path: string) =>
  Bun.YAML.parse(await Bun.file(join(import.meta.dir, "..", path)).text()) as WorkflowFile;

describe("workflow files", () => {
  test.each([CI, DOCS])("the listed jobs are the jobs in %s", async (path) => {
    const { jobs } = await readWorkflow(path);
    const names = Object.entries(jobs).flatMap(([id, { name = id, strategy }]) =>
      Object.entries(strategy?.matrix ?? {}).reduce(
        (all, [key, values]) => all.flatMap((n) => values.map((v) => n.replaceAll(`\${{ matrix.${key} }}`, v))),
        [name],
      ),
    );
    expect(WORKFLOWS.find((w) => w.path === path)?.jobs.toSorted()).toEqual(names.toSorted());
  });

  test("the release waits for the check, which can only read", async () => {
    const { jobs } = await readWorkflow(".github/workflows/release.yml");
    expect(jobs.release?.needs).toBe("ci-passed");
    expect(jobs.release?.if).toBe(jobs["ci-passed"]?.if);
    expect(jobs["ci-passed"]?.permissions).toEqual({ actions: "read", contents: "read" });
  });
});
