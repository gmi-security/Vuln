import { assessEvidenceReport } from "../scripts/testing/evidence.mjs";
import { downloadAuthenticatedArchive, fetchAuthenticatedArtifact, fetchAuthenticatedRun,
  fetchAuthenticatedSource } from "./github-evidence.mjs";
import { verifyReportArchive } from "./report-archive.mjs";
import { readProtectedJson } from "./inspection.mjs";

// The CI digest is an expectation until the transaction independently seals the local build.
export async function verifyCiEvidence({ runId, attempt, commitSha, workflow, workflowId, workflowPath,
  job, token, archive, allowedArchiveHosts, releaseArtifactSha256, fetchImpl = fetch,
  now = Date.now() } = {}) {
  const run = await fetchAuthenticatedRun({ runId, attempt, commitSha, workflow, workflowId,
    workflowPath, job, token, fetchImpl });
  if (!run.ok) return run;
  const source = await fetchAuthenticatedSource({ commitSha, token, fetchImpl });
  if (!source.ok) return source;
  const artifact = await fetchAuthenticatedArtifact({ runId, attempt, commitSha, token, fetchImpl });
  if (!artifact.ok) return artifact;
  let archiveBytes = archive;
  if (archiveBytes === undefined) {
    const downloaded = await downloadAuthenticatedArchive({ artifactId: artifact.artifactId, token,
      allowedHosts: allowedArchiveHosts, fetchImpl });
    if (!downloaded.ok) return downloaded;
    archiveBytes = downloaded.archive;
  }
  const extracted = verifyReportArchive(archiveBytes, artifact.archiveSha256);
  if (!extracted.ok) return extracted;
  const candidateDigest = releaseArtifactSha256 ?? extracted.report.releaseArtifactSha256;
  const expected = { repository: run.repository, commitSha, treeSha: source.treeSha,
    lockfileSha256: source.lockfileSha256, workflow, job, runId, attempt,
    releaseArtifactSha256: candidateDigest };
  const assessment = assessEvidenceReport(extracted.report, expected, { now });
  if (!assessment.ok) return assessment;
  return { ok: true, code: "CI_EVIDENCE_VERIFIED", trusted: true, sourceSha: commitSha,
    treeSha: source.treeSha, releaseArtifactSha256: candidateDigest, runId, attempt,
    artifactId: artifact.artifactId };
}

export async function verifyProtectedCiEvidence({ proposalFile, credentialFile, anchor = "/",
  ownerUid = 0, fetchImpl = fetch, now = Date.now() } = {}) {
  try {
    const [proposal, credential] = await Promise.all([
      readProtectedJson(proposalFile, { anchor, ownerUid }),
      readProtectedJson(credentialFile, { anchor, ownerUid })]);
    if (!proposal || Object.keys(proposal).sort().join() !==
        "allowedArchiveHosts,attempt,commitSha,job,runId,version,workflow,workflowId,workflowPath" ||
        proposal.version !== 1 || !credential || Object.keys(credential).sort().join() !== "token,version" ||
        credential.version !== 1) return { ok: false, code: "CI_CONFIG_INVALID" };
    return await verifyCiEvidence({ ...proposal, token: credential.token, fetchImpl, now });
  } catch { return { ok: false, code: "CI_EVIDENCE_UNAVAILABLE" }; }
}
