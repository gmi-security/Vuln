import { assessEvidenceReport } from "../scripts/testing/evidence.mjs";
import { downloadAuthenticatedArchive, fetchAuthenticatedArtifact, fetchAuthenticatedRun,
  fetchAuthenticatedSource } from "./github-evidence.mjs";
import { verifyReportArchive } from "./report-archive.mjs";

// The caller supplies independently downloaded archive bytes and the sealed local release digest.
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
  const expected = { repository: run.repository, commitSha, treeSha: source.treeSha,
    lockfileSha256: source.lockfileSha256, workflow, job, runId, attempt, releaseArtifactSha256 };
  const assessment = assessEvidenceReport(extracted.report, expected, { now });
  if (!assessment.ok) return assessment;
  return { ok: true, code: "CI_EVIDENCE_VERIFIED", trusted: true, sourceSha: commitSha,
    treeSha: source.treeSha, releaseArtifactSha256, runId, attempt, artifactId: artifact.artifactId };
}
