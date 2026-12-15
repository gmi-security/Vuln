import { createHash } from "node:crypto";

const invalid = code => ({ ok: false, code });

async function getJson(url, token, fetchImpl) {
  const response = await fetchImpl(url, { redirect: "error", signal: AbortSignal.timeout(5000),
    headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json",
      "x-github-api-version": "2022-11-28" } });
  if (response.status !== 200 || !response.headers.get("content-type")?.includes("application/json"))
    throw new Error("GITHUB_RESPONSE_INVALID");
  const reader = response.body.getReader();
  let size = 0;
  const chunks = [];
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > 1_048_576) { await reader.cancel(); throw new Error("GITHUB_RESPONSE_INVALID"); }
    chunks.push(value);
  }
  return JSON.parse(Buffer.concat(chunks).toString("utf8"));
}

export async function fetchAuthenticatedSource({ commitSha, token, fetchImpl = fetch } = {}) {
  if (!/^[a-f0-9]{40}$/.test(commitSha ?? "") || typeof token !== "string" || !token ||
      /[\r\n]/.test(token)) return invalid("GITHUB_REQUEST_INVALID");
  const base = "https://api.github.com/repos/gmi-security/Vuln";
  try {
    const commit = await getJson(`${base}/git/commits/${commitSha}`, token, fetchImpl);
    if (commit.sha !== commitSha || !/^[a-f0-9]{40}$/.test(commit.tree?.sha ?? ""))
      return invalid("GITHUB_SOURCE_MISMATCH");
    const lockfile = await getJson(`${base}/contents/package-lock.json?ref=${commitSha}`, token, fetchImpl);
    if (lockfile.type !== "file" || lockfile.path !== "package-lock.json" || lockfile.encoding !== "base64" ||
        !Number.isSafeInteger(lockfile.size) || lockfile.size < 1 || lockfile.size > 1_000_000 ||
        !/^[a-f0-9]{40}$/.test(lockfile.sha ?? "") || typeof lockfile.content !== "string")
      return invalid("GITHUB_LOCKFILE_INVALID");
    const encoded = lockfile.content.replace(/\s/g, "");
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(encoded))
      return invalid("GITHUB_LOCKFILE_INVALID");
    const bytes = Buffer.from(encoded, "base64");
    const blobSha = createHash("sha1").update(`blob ${bytes.length}\0`).update(bytes).digest("hex");
    if (bytes.length !== lockfile.size || blobSha !== lockfile.sha) return invalid("GITHUB_LOCKFILE_MISMATCH");
    return { ok: true, code: "GITHUB_SOURCE_VERIFIED", commitSha, treeSha: commit.tree.sha,
      lockfileSha256: createHash("sha256").update(bytes).digest("hex") };
  } catch { return invalid("GITHUB_UNAVAILABLE"); }
}

// Authentication establishes run and job metadata only. The caller must still
// verify source tree, report archive, artifact bytes, and mandatory gates.
export async function fetchAuthenticatedRun({ runId, attempt, commitSha, workflow, workflowId, job, token,
  fetchImpl = fetch } = {}) {
  if (!Number.isSafeInteger(runId) || runId < 1 || !Number.isSafeInteger(attempt) || attempt < 1 ||
      !Number.isSafeInteger(workflowId) || workflowId < 1 || !/^[a-f0-9]{40}$/.test(commitSha ?? "") ||
      typeof workflow !== "string" || !workflow || typeof job !== "string" || !job ||
      typeof token !== "string" || !token || /[\r\n]/.test(token)) return invalid("GITHUB_REQUEST_INVALID");
  const base = "https://api.github.com/repos/gmi-security/Vuln";
  try {
    const run = await getJson(`${base}/actions/runs/${runId}`, token, fetchImpl);
    if (run.id !== runId || run.repository?.full_name !== "gmi-security/Vuln" ||
        run.head_sha !== commitSha || run.head_branch !== "main" || run.event !== "push" ||
        run.status !== "completed" || run.conclusion !== "success" || run.name !== workflow ||
        run.workflow_id !== workflowId || run.run_attempt !== attempt)
      return invalid("GITHUB_RUN_MISMATCH");
    const jobs = await getJson(`${base}/actions/runs/${runId}/attempts/${attempt}/jobs?per_page=100`, token, fetchImpl);
    if (!Number.isSafeInteger(jobs.total_count) || !Array.isArray(jobs.jobs) ||
        jobs.total_count !== jobs.jobs.length || jobs.jobs.length > 100) return invalid("GITHUB_JOBS_INCOMPLETE");
    const matches = jobs.jobs.filter(row => row.name === job);
    if (matches.length !== 1 || matches[0].status !== "completed" || matches[0].conclusion !== "success" ||
        matches[0].run_id !== runId || matches[0].head_sha !== commitSha) return invalid("GITHUB_JOB_MISMATCH");
    return { ok: true, code: "GITHUB_RUN_VERIFIED", repository: "gmi-security/Vuln", commitSha,
      workflow, workflowId, job, runId, attempt, jobId: matches[0].id };
  } catch { return invalid("GITHUB_UNAVAILABLE"); }
}
