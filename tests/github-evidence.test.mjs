import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { fetchAuthenticatedArtifact, fetchAuthenticatedRun, fetchAuthenticatedSource } from "../ops/github-evidence.mjs";

const sha = "a".repeat(40);
const input = { runId: 42, attempt: 2, commitSha: sha, workflow: "release", workflowId: 123,
  workflowPath: ".github/workflows/release.yml", job: "validate", token: "synthetic-token" };
const run = { id: 42, repository: { full_name: "gmi-security/Vuln" }, head_sha: sha,
  head_branch: "main", event: "push", status: "completed", conclusion: "success",
  name: "release", workflow_id: 123, path: ".github/workflows/release.yml@main", run_attempt: 2 };
const definition = { id: 123, name: "release", path: ".github/workflows/release.yml", state: "active" };
const jobs = { total_count: 1, jobs: [{ id: 7, run_id: 42, head_sha: sha, name: "validate",
  status: "completed", conclusion: "success" }] };
function fixture(runValue = run, jobsValue = jobs, workflowValue = definition) {
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url, options });
    return Response.json(url.includes("/jobs?") ? jobsValue :
      url.includes("/workflows/") ? workflowValue : runValue);
  };
  return { calls, fetchImpl };
}

test("authenticated reader binds exact main run, attempt and successful job without returning token", async () => {
  const f = fixture();
  const result = await fetchAuthenticatedRun({ ...input, fetchImpl: f.fetchImpl });
  assert.deepEqual(result, { ok: true, code: "GITHUB_RUN_VERIFIED", repository: "gmi-security/Vuln",
    commitSha: sha, workflow: "release", workflowId: 123,
    workflowPath: ".github/workflows/release.yml", job: "validate", runId: 42, attempt: 2, jobId: 7 });
  assert.equal(f.calls.length, 3);
  assert.ok(f.calls.every(call => call.url.startsWith("https://api.github.com/repos/gmi-security/Vuln/")));
  assert.ok(f.calls.every(call => call.options.headers.authorization === "Bearer synthetic-token"));
  assert.ok(f.calls[1].url.endsWith("/actions/workflows/123"));
  assert.ok(f.calls[2].url.includes("/runs/42/attempts/2/jobs?"));
  assert.equal(JSON.stringify(result).includes("synthetic-token"), false);
});

test("wrong source, branch, conclusion, job or incomplete pagination fails closed", async () => {
  for (const changed of [{ run: { ...run, head_sha: "b".repeat(40) }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, head_branch: "feature" }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, conclusion: "failure" }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, workflow_id: 124 }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, run_attempt: 3 }, code: "GITHUB_RUN_MISMATCH" },
    { run: { ...run, path: ".github/workflows/other.yml" }, code: "GITHUB_RUN_MISMATCH" },
    { definition: { ...definition, state: "disabled_manually" }, code: "GITHUB_WORKFLOW_MISMATCH" },
    { jobs: { total_count: 2, jobs: jobs.jobs }, code: "GITHUB_JOBS_INCOMPLETE" },
    { jobs: { total_count: 1, jobs: [{ ...jobs.jobs[0], conclusion: "failure" }] }, code: "GITHUB_JOB_MISMATCH" },
    { jobs: { total_count: 1, jobs: [{ ...jobs.jobs[0], head_sha: "b".repeat(40) }] }, code: "GITHUB_JOB_MISMATCH" }]) {
    const f = fixture(changed.run ?? run, changed.jobs ?? jobs, changed.definition ?? definition);
    assert.equal((await fetchAuthenticatedRun({ ...input, fetchImpl: f.fetchImpl })).code, changed.code);
  }
  assert.equal((await fetchAuthenticatedRun({ ...input, token: "bad\nheader" })).code, "GITHUB_REQUEST_INVALID");
});

test("source reader binds tree and lockfile bytes to exact commit", async () => {
  const bytes = Buffer.from('{"lockfileVersion":3}\n');
  const blobSha = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
  const treeSha = "b".repeat(40);
  const commit = { sha, tree: { sha: treeSha } };
  const lockfile = { type: "file", path: "package-lock.json", encoding: "base64", size: bytes.length,
    sha: blobSha, content: bytes.toString("base64") };
  const calls = [];
  const fetchImpl = async url => {
    calls.push(url);
    return Response.json(url.includes("/git/commits/") ? commit : lockfile);
  };
  assert.deepEqual(await fetchAuthenticatedSource({ commitSha: sha, token: "synthetic-token", fetchImpl }),
    { ok: true, code: "GITHUB_SOURCE_VERIFIED", commitSha: sha, treeSha,
      lockfileSha256: createHash("sha256").update(bytes).digest("hex") });
  assert.equal(calls.length, 2);
  assert.ok(calls[1].endsWith(`/contents/package-lock.json?ref=${sha}`));
  for (const [changedCommit, changedLockfile, code] of [
    [{ ...commit, tree: { sha: "invalid" } }, lockfile, "GITHUB_SOURCE_MISMATCH"],
    [commit, { ...lockfile, sha: "c".repeat(40) }, "GITHUB_LOCKFILE_MISMATCH"],
    [commit, { ...lockfile, content: "%%%" }, "GITHUB_LOCKFILE_INVALID"],
    [commit, { ...lockfile, size: bytes.length + 1 }, "GITHUB_LOCKFILE_MISMATCH"]]) {
    const changedFetch = async url => Response.json(url.includes("/git/commits/") ? changedCommit : changedLockfile);
    assert.equal((await fetchAuthenticatedSource({ commitSha: sha, token: "synthetic-token",
      fetchImpl: changedFetch })).code, code);
  }
});

test("artifact metadata binds one unexpired archive digest to the exact run and source", async () => {
  const artifact = { id: 9, name: "validation-evidence", expired: false, size_in_bytes: 123,
    digest: `sha256:${"c".repeat(64)}`, workflow_run: { id: 42, head_sha: sha, head_branch: "main" } };
  const input = { runId: 42, commitSha: sha, artifactName: artifact.name, token: "synthetic-token" };
  const fetchImpl = async () => Response.json({ total_count: 1, artifacts: [artifact] });
  assert.deepEqual(await fetchAuthenticatedArtifact({ ...input, fetchImpl }),
    { ok: true, code: "GITHUB_ARTIFACT_METADATA_VERIFIED", artifactId: 9,
      archiveSha256: "c".repeat(64), archiveSize: 123 });
  for (const [changed, code] of [
    [{ ...artifact, expired: true }, "GITHUB_ARTIFACT_MISMATCH"],
    [{ ...artifact, digest: "sha256:bad" }, "GITHUB_ARTIFACT_MISMATCH"],
    [{ ...artifact, workflow_run: { ...artifact.workflow_run, head_sha: "b".repeat(40) } }, "GITHUB_ARTIFACT_MISMATCH"]]) {
    const changedFetch = async () => Response.json({ total_count: 1, artifacts: [changed] });
    assert.equal((await fetchAuthenticatedArtifact({ ...input, fetchImpl: changedFetch })).code, code);
  }
  const duplicateFetch = async () => Response.json({ total_count: 2, artifacts: [artifact, artifact] });
  assert.equal((await fetchAuthenticatedArtifact({ ...input, fetchImpl: duplicateFetch })).code,
    "GITHUB_ARTIFACT_MISMATCH");
  const incompleteFetch = async () => Response.json({ total_count: 2, artifacts: [artifact] });
  assert.equal((await fetchAuthenticatedArtifact({ ...input, fetchImpl: incompleteFetch })).code,
    "GITHUB_ARTIFACTS_INCOMPLETE");
});
