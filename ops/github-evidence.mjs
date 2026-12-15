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

// Authentication establishes run and job metadata only. The caller must still
// verify source tree, report archive, artifact bytes, and mandatory gates.
export async function fetchAuthenticatedRun({ runId, commitSha, workflow, job, token,
  fetchImpl = fetch } = {}) {
  if (!Number.isSafeInteger(runId) || runId < 1 || !/^[a-f0-9]{40}$/.test(commitSha ?? "") ||
      typeof workflow !== "string" || !workflow || typeof job !== "string" || !job ||
      typeof token !== "string" || !token || /[\r\n]/.test(token)) return invalid("GITHUB_REQUEST_INVALID");
  const base = "https://api.github.com/repos/gmi-security/Vuln";
  try {
    const run = await getJson(`${base}/actions/runs/${runId}`, token, fetchImpl);
    if (run.id !== runId || run.repository?.full_name !== "gmi-security/Vuln" ||
        run.head_sha !== commitSha || run.head_branch !== "main" || run.event !== "push" ||
        run.status !== "completed" || run.conclusion !== "success" || run.name !== workflow ||
        !Number.isSafeInteger(run.run_attempt) || run.run_attempt < 1)
      return invalid("GITHUB_RUN_MISMATCH");
    const jobs = await getJson(`${base}/actions/runs/${runId}/jobs?per_page=100`, token, fetchImpl);
    if (!Number.isSafeInteger(jobs.total_count) || !Array.isArray(jobs.jobs) ||
        jobs.total_count !== jobs.jobs.length || jobs.jobs.length > 100) return invalid("GITHUB_JOBS_INCOMPLETE");
    const matches = jobs.jobs.filter(row => row.name === job);
    if (matches.length !== 1 || matches[0].status !== "completed" || matches[0].conclusion !== "success" ||
        matches[0].run_id !== runId) return invalid("GITHUB_JOB_MISMATCH");
    return { ok: true, code: "GITHUB_RUN_VERIFIED", repository: "gmi-security/Vuln", commitSha,
      workflow, job, runId, attempt: run.run_attempt, jobId: matches[0].id };
  } catch { return invalid("GITHUB_UNAVAILABLE"); }
}
