import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { deflateRawSync } from "node:zlib";
import { downloadAuthenticatedArchive, fetchAuthenticatedArtifact, fetchAuthenticatedRun,
  fetchAuthenticatedSource } from "../ops/github-evidence.mjs";
import { verifyReportArchive } from "../ops/report-archive.mjs";
import { verifyCiEvidence, verifyProtectedCiEvidence } from "../ops/verify-ci-evidence.mjs";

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
  const artifact = { id: 9, name: "validation-evidence-42-2", expired: false, size_in_bytes: 123,
    digest: `sha256:${"c".repeat(64)}`, workflow_run: { id: 42, head_sha: sha, head_branch: "main" } };
  const input = { runId: 42, attempt: 2, commitSha: sha, token: "synthetic-token" };
  const fetchImpl = async () => Response.json({ total_count: 1, artifacts: [artifact] });
  assert.deepEqual(await fetchAuthenticatedArtifact({ ...input, fetchImpl }),
    { ok: true, code: "GITHUB_ARTIFACT_METADATA_VERIFIED", artifactId: 9,
      archiveSha256: "c".repeat(64), archiveSize: 123 });
  for (const [changed, code] of [
    [{ ...artifact, expired: true }, "GITHUB_ARTIFACT_MISMATCH"],
    [{ ...artifact, name: "validation-evidence-42-1" }, "GITHUB_ARTIFACT_MISMATCH"],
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

test("archive downloader follows one reviewed HTTPS redirect without forwarding the token", async () => {
  const bytes = Buffer.from("archive bytes");
  const calls = [];
  const fetchImpl = async (url, options) => {
    calls.push({ url: String(url), options });
    return calls.length === 1 ? new Response(null, { status: 302,
      headers: { location: "https://artifact.example.test/download?signature=synthetic" } }) :
      new Response(bytes);
  };
  const options = { artifactId: 9, token: "synthetic-token", allowedHosts: ["artifact.example.test"], fetchImpl };
  const result = await downloadAuthenticatedArchive(options);
  assert.equal(result.code, "GITHUB_ARCHIVE_DOWNLOADED");
  assert.deepEqual(result.archive, bytes);
  assert.equal(calls[0].options.headers.authorization, "Bearer synthetic-token");
  assert.equal(calls[1].options.headers, undefined);
  const redirectOnly = async () => new Response(null, { status: 302,
    headers: { location: "https://artifact.example.test/download" } });
  assert.equal((await downloadAuthenticatedArchive({ ...options, allowedHosts: ["other.example.test"],
    fetchImpl: redirectOnly })).code,
    "GITHUB_ARCHIVE_REDIRECT_INVALID");
  assert.equal((await downloadAuthenticatedArchive({ ...options, allowedHosts: ["127.0.0.1"] })).code,
    "GITHUB_REQUEST_INVALID");
});

function archiveFixture(report, method = 8) {
  const name = Buffer.from("validation-report.json");
  const plain = Buffer.from(JSON.stringify(report));
  const content = method === 8 ? deflateRawSync(plain) : plain;
  const local = Buffer.alloc(30);
  local.writeUInt32LE(0x04034b50);
  local.writeUInt16LE(method, 8);
  local.writeUInt32LE(content.length, 18);
  local.writeUInt32LE(plain.length, 22);
  local.writeUInt16LE(name.length, 26);
  const central = Buffer.alloc(46);
  central.writeUInt32LE(0x02014b50);
  central.writeUInt16LE(method, 10);
  central.writeUInt32LE(content.length, 20);
  central.writeUInt32LE(plain.length, 24);
  central.writeUInt16LE(name.length, 28);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50);
  end.writeUInt16LE(1, 8);
  end.writeUInt16LE(1, 10);
  end.writeUInt32LE(central.length + name.length, 12);
  end.writeUInt32LE(local.length + name.length + content.length, 16);
  return Buffer.concat([local, name, content, central, name, end]);
}

test("report archive verifies trusted ZIP digest, one bounded JSON member and deflate", () => {
  const report = { version: 1, ok: true };
  for (const method of [0, 8]) {
    const archive = archiveFixture(report, method);
    const digest = createHash("sha256").update(archive).digest("hex");
    assert.deepEqual(verifyReportArchive(archive, digest),
      { ok: true, code: "REPORT_ARCHIVE_VERIFIED", report });
    assert.equal(verifyReportArchive(archive, "a".repeat(64)).code, "REPORT_ARCHIVE_DIGEST_MISMATCH");
    const changed = Buffer.from(archive);
    changed.writeUInt16LE(2, changed.length - 14);
    assert.equal(verifyReportArchive(changed, createHash("sha256").update(changed).digest("hex")).code,
      "REPORT_ARCHIVE_INVALID");
  }
  const oversized = archiveFixture({ payload: "x".repeat(1_048_576) });
  assert.equal(verifyReportArchive(oversized, createHash("sha256").update(oversized).digest("hex")).code,
    "REPORT_ARCHIVE_INVALID");
  const renamed = archiveFixture({ ok: true });
  renamed.write("../", 30);
  assert.equal(verifyReportArchive(renamed, createHash("sha256").update(renamed).digest("hex")).code,
    "REPORT_ARCHIVE_INVALID");
});

test("complete verifier binds authenticated metadata, archive bytes, mandatory gates and sealed release", async () => {
  const lockBytes = Buffer.from("synthetic lockfile");
  const treeSha = "b".repeat(40);
  const releaseArtifactSha256 = "d".repeat(64);
  const contractBytes = readFileSync(new URL("../ops/validation-contract.json", import.meta.url));
  const contract = JSON.parse(contractBytes);
  const now = Date.parse("2026-12-15T12:00:00Z");
  const report = { version: 1, contractSha256: createHash("sha256").update(contractBytes).digest("hex"),
    repository: "gmi-security/Vuln", commitSha: sha, treeSha,
    lockfileSha256: createHash("sha256").update(lockBytes).digest("hex"), workflow: "release",
    job: "validate", runId: 42, attempt: 2, releaseArtifactSha256, profile: "ci", platform: "linux",
    completedAt: "2026-12-15T11:00:00Z", ok: true,
    stages: contract.stages.map(stage => ({ id: stage.id, status: "PASS", skipped: 0,
      testCount: stage.requiresTests ? 1 : 0 })),
    gates: Object.fromEntries(contract.gates.map(gate => [gate, "PASS"])) };
  const lockfile = { type: "file", path: "package-lock.json", encoding: "base64", size: lockBytes.length,
    sha: createHash("sha1").update(`blob ${lockBytes.length}\0`).update(lockBytes).digest("hex"),
    content: lockBytes.toString("base64") };
  let archive = archiveFixture(report);
  let artifact = { id: 9, name: "validation-evidence-42-2", expired: false,
    size_in_bytes: archive.length, digest: `sha256:${createHash("sha256").update(archive).digest("hex")}`,
    workflow_run: { id: 42, head_sha: sha, head_branch: "main" } };
  const fetchImpl = async url => Response.json(url.includes("/jobs?") ? jobs :
    url.includes("/workflows/") ? definition : url.includes("/git/commits/") ?
      { sha, tree: { sha: treeSha } } : url.includes("/contents/") ? lockfile :
        url.includes("/artifacts?") ? { total_count: 1, artifacts: [artifact] } : run);
  const options = { ...input, archive, releaseArtifactSha256, fetchImpl, now };
  assert.equal((await verifyCiEvidence(options)).code, "CI_EVIDENCE_VERIFIED");
  const prebuild = await verifyCiEvidence({ ...options, releaseArtifactSha256: undefined });
  assert.equal(prebuild.code, "CI_EVIDENCE_VERIFIED");
  assert.equal(prebuild.releaseArtifactSha256, releaseArtifactSha256);
  const downloadFetch = async (url, fetchOptions) => String(url).endsWith("/artifacts/9/zip") ?
    new Response(null, { status: 302, headers: { location: "https://artifact.example.test/download" } }) :
    String(url).startsWith("https://artifact.example.test/") ? new Response(archive) :
      fetchImpl(url, fetchOptions);
  assert.equal((await verifyCiEvidence({ ...options, archive: undefined,
    allowedArchiveHosts: ["artifact.example.test"], fetchImpl: downloadFetch })).code,
    "CI_EVIDENCE_VERIFIED");
  if (process.platform === "linux") {
    const root = await mkdtemp(join(tmpdir(), "vuln-evidence-"));
    try {
      const proposalFile = join(root, "proposal.json"), credentialFile = join(root, "credential.json");
      const { token, ...identity } = input;
      await writeFile(proposalFile, JSON.stringify({ version: 1, ...identity,
        allowedArchiveHosts: ["artifact.example.test"] }), { mode: 0o600 });
      await writeFile(credentialFile, JSON.stringify({ version: 1, token }), { mode: 0o600 });
      const protectedResult = await verifyProtectedCiEvidence({ proposalFile, credentialFile,
        anchor: root, ownerUid: null, fetchImpl: downloadFetch, now });
      assert.equal(protectedResult.code, "CI_EVIDENCE_VERIFIED");
      assert.equal(JSON.stringify(protectedResult).includes(token), false);
    } finally { await rm(root, { recursive: true, force: true }); }
  }
  assert.equal((await verifyCiEvidence({ ...options, releaseArtifactSha256: "e".repeat(64) })).code,
    "EVIDENCE_IDENTITY_MISMATCH");
  const changed = Buffer.from(archive);
  changed[40] ^= 1;
  assert.equal((await verifyCiEvidence({ ...options, archive: changed })).code,
    "REPORT_ARCHIVE_DIGEST_MISMATCH");
  report.gates[contract.gates[0]] = "SKIP";
  archive = archiveFixture(report);
  artifact = { ...artifact, digest: `sha256:${createHash("sha256").update(archive).digest("hex")}` };
  assert.equal((await verifyCiEvidence({ ...options, archive })).code, "MANDATORY_GATE_FAILED");
});
