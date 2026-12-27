#!/usr/bin/env bun
/**
 * Stops a release unless every CI job passed on the exact commit.
 *
 * Usage: GH_TOKEN=… bun scripts/check-ci-passed.ts <owner/repo> <full commit sha>
 *
 * Only runs for the push to main count: a pull request run can carry the same
 * commit but tests a merge that may never land. GitHub keeps a rerun under the
 * same run and lists its jobs with filter=latest, including the ones it did
 * not run again, so the newest result of each job is the one checked.
 */

export interface Workflow {
  path: string;
  event: string;
  /** Run name, needed only where the event does not say what started the run. */
  runName?: string;
  /** Jobs that must exist. A job that is not listed must still pass. */
  jobs: string[];
}

export const WORKFLOWS: Workflow[] = [
  {
    path: ".github/workflows/ci.yml",
    event: "push",
    jobs: ["test", "Packed staged check (ubuntu-latest)", "Packed staged check (macos-latest)", "Real scanners"],
  },
  { path: ".github/workflows/docs-sync.yml", event: "push", jobs: ["docs-sync"] },
  // Set up in the repository settings, so GitHub picks the job names. All its
  // runs have the event "dynamic"; only the name tells a push from a PR.
  { path: "dynamic/github-code-scanning/codeql", event: "dynamic", runName: "Push on main", jobs: [] },
];

interface Result {
  name: string;
  status: string;
  conclusion: string | null;
}

interface Run extends Result {
  id: number;
  path: string;
  event: string;
  head_sha: string;
  head_branch: string | null;
  run_number: number;
}

export type Get = (path: string) => Promise<unknown>;

function problem(result: Result): string | null {
  if (result.status !== "completed") return `still running (${result.status})`;
  return result.conclusion === "success" ? null : (result.conclusion ?? "no result");
}

/** One line per job that did not pass. Empty means the commit can be released. */
export async function findProblems(get: Get, repo: string, sha: string): Promise<string[]> {
  const runs = (await get(`repos/${repo}/actions/runs?head_sha=${sha}&branch=main&per_page=100`)) as {
    total_count: number;
    workflow_runs: Run[];
  };
  if (runs.total_count > runs.workflow_runs.length) throw new Error("Too many workflow runs on this commit to check them all");

  const problems: string[] = [];
  for (const workflow of WORKFLOWS) {
    const run = runs.workflow_runs
      .filter(
        (r) =>
          r.path === workflow.path &&
          r.event === workflow.event &&
          r.head_sha === sha &&
          r.head_branch === "main" &&
          (workflow.runName === undefined || r.name === workflow.runName),
      )
      .reduce<Run | null>((newest, r) => (newest === null || r.run_number > newest.run_number ? r : newest), null);
    if (run === null) {
      problems.push(`${workflow.path}: missing, no run for the push to main`);
      continue;
    }

    const { total_count, jobs } = (await get(`repos/${repo}/actions/runs/${run.id}/jobs?filter=latest&per_page=100`)) as {
      total_count: number;
      jobs: Result[];
    };
    if (total_count > jobs.length) throw new Error(`Too many jobs in run ${run.id} to check them all`);

    const found = jobs.flatMap((job) => {
      const why = problem(job);
      return why === null ? [] : [`${job.name}: ${why} (run ${run.id})`];
    });
    const missing = workflow.jobs
      .filter((name) => !jobs.some((job) => job.name === name))
      .map((name) => `${name}: missing (run ${run.id})`);
    problems.push(...found, ...missing);

    // The jobs can all look fine while the run has more to start.
    const runProblem = problem(run);
    if (found.length + missing.length === 0 && runProblem !== null) problems.push(`${workflow.path}: ${runProblem} (run ${run.id})`);
  }
  return problems;
}

async function gh(path: string): Promise<unknown> {
  const proc = Bun.spawn(["gh", "api", path], { stdout: "pipe", stderr: "inherit" });
  const [text, code] = await Promise.all([new Response(proc.stdout).text(), proc.exited]);
  if (code !== 0) throw new Error(`Could not read ${path}`);
  return JSON.parse(text);
}

if (import.meta.main) {
  const [repo = "", sha = ""] = process.argv.slice(2);
  if (!/^[\w.-]+\/[\w.-]+$/.test(repo) || !/^[0-9a-f]{40}$/.test(sha)) {
    console.error("Usage: bun scripts/check-ci-passed.ts <owner/repo> <full commit sha>");
    process.exit(2);
  }
  const problems = await findProblems(gh, repo, sha);
  if (problems.length > 0) {
    console.error(`Not releasing ${sha}. These checks did not pass on it:`);
    for (const line of problems) console.error(`  - ${line}`);
    console.error("Rerun them or wait for them to finish, then start the release again.");
    process.exit(1);
  }
  console.log(`Every CI job passed on ${sha}.`);
}
