import test from "node:test";
import assert from "node:assert/strict";
import { fetchAuthenticatedRun } from "../ops/github-evidence.mjs";

const sha = "a".repeat(40);
const input = { runId: 42, commitSha: sha, workflow: "release", job: "validate", token: "synthetic-token" };
const run = { id: 42, repository: { full_name: "gmi-security/Vuln" }, head_sha: sha,
  head_branch: "main", event: "push", status: "completed", conclusion: "success",
  name: "release", run_attempt: 2 };
const jobs = { total_count: 1, jobs: [{ id: 7, run_id: 42, name: "validate", status: "completed", conclusion: "success" }] };
function fixture(runValue = run, jobsValue = jobs) {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return Response.json(url.includes("/jobs?") ? jobsValue : runValue);
  };
  return { calls, fetchImpl };
}

test("authenticated reader binds exact main run, attempt and successful job without returning token", async () => {
  const f = fixture();
  const result = await fetchAuthenticatedRun({ ...input, fetchImpl: f.fetchImpl });
  assert.deepEqual(result, { ok: true, code: "GITHUB_RUN_VERIFIED", repository: "gmi-security/Vuln",
    commitSha: sha, workflow: "release", job: "validate", runId: 42, attempt: 2, jobId: 7 });
  assert.equal(f.calls.length, 2);
  assert.ok(f.calls.every(call => call.url.startsWith("https://api.github.com/repos/gmi-security/Vuln/")));
  assert.ok(f.calls.every(call => call.options.headers.authorization === "Bearer synthetic-token"));
  assert.equal(JSON.stringify(result).includes("synthetic-token"), false);
});

test("wrong source, branch, conclusion, job or incomplete pagination fails closed", async () => {
  for (const changed of [{ run: { ...run, head_sha: "b".repeat(40) }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, head_branch: "feature" }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, conclusion: "failure" }, code: "GITHUB_RUN_MISMATCH" },
    { jobs: { total_count: 2, jobs: jobs.jobs }, code: "GITHUB_JOBS_INCOMPLETE" },
    { jobs: { total_count: 1, jobs: [{ ...jobs.jobs[0], conclusion: "failure" }] }, code: "GITHUB_JOB_MISMATCH" }]) {
    const f = fixture(changed.run ?? run, changed.jobs ?? jobs);
    assert.equal((await fetchAuthenticatedRun({ ...input, fetchImpl: f.fetchImpl })).code, changed.code);
  }
  assert.equal((await fetchAuthenticatedRun({ ...input, token: "bad\nheader" })).code, "GITHUB_REQUEST_INVALID");
});
