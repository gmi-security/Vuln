import { isAbsolute, join } from "node:path";
import { acquireDeploymentLock } from "./lock.mjs";
import { beginJournal, appendJournal } from "./journal.mjs";

const required = ["verifyEvidence", "inspectCurrent", "checkResources", "build", "verifyArtifact",
  "reconcileSchedulers", "freezeAdmission", "drain", "activate", "verifyActive"];
const requireProof = (value, key, code) => { if (value?.[key] !== true) throw new Error(code); };

// This runner accepts only explicitly supplied, independently reviewed adapters.
// On any failure the lock and journal remain for operator reconciliation.
export async function runDeploymentTransaction({ lockPath, journalRoot, sourceSha, anchor = "/", ownerUid = 0,
  adapters } = {}) {
  if (!/^[a-f0-9]{40}$/.test(sourceSha ?? "") || !adapters ||
      required.some(name => typeof adapters[name] !== "function")) throw new Error("TRANSACTION_CONFIG_INVALID");
  const lock = await acquireDeploymentLock(lockPath, { anchor, ownerUid });
  const journalPath = join(journalRoot, lock.operationId);
  await beginJournal(journalPath, { operationId: lock.operationId, sourceSha }, { anchor, ownerUid });
  const context = Object.freeze({ operationId: lock.operationId, sourceSha });
  const evidence = await adapters.verifyEvidence(context);
  requireProof(evidence, "trusted", "CI_EVIDENCE_UNVERIFIED");
  if (evidence.sourceSha !== sourceSha) throw new Error("CI_SOURCE_MISMATCH");
  if (!/^[a-f0-9]{64}$/.test(evidence.releaseArtifactSha256 ?? "") ||
      !/^[a-f0-9]{40}$/.test(evidence.treeSha ?? "") ||
      !Number.isSafeInteger(evidence.runId) || evidence.runId < 1 ||
      !Number.isSafeInteger(evidence.attempt) || evidence.attempt < 1)
    throw new Error("CI_EVIDENCE_IDENTITY_INVALID");
  const verified = Object.freeze({ ...context, evidence: Object.freeze({
    treeSha: evidence.treeSha, runId: evidence.runId, attempt: evidence.attempt,
    releaseArtifactSha256: evidence.releaseArtifactSha256 }) });
  await appendJournal(journalPath, lock.operationId, "EVIDENCE_VERIFIED", verified.evidence);
  const before = await adapters.inspectCurrent(verified);
  if (!before?.generation || typeof before.generation !== "string") throw new Error("RUNTIME_GENERATION_UNVERIFIED");
  await lock.assertOwner();
  requireProof(await adapters.checkResources({ ...verified, phase: "build" }), "ok", "RESOURCES_UNAVAILABLE");
  const built = await adapters.build(verified);
  if (!isAbsolute(built?.path ?? "") || built.sourceSha !== sourceSha ||
      built.digest !== evidence.releaseArtifactSha256) throw new Error("BUILD_IDENTITY_MISMATCH");
  const candidate = Object.freeze({ ...verified, release: Object.freeze({
    path: built.path, sourceSha: built.sourceSha, digest: built.digest }) });
  const artifact = await adapters.verifyArtifact(candidate);
  requireProof(artifact, "ok", "ARTIFACT_UNVERIFIED");
  if (artifact.sourceSha !== sourceSha || artifact.digest !== evidence.releaseArtifactSha256)
    throw new Error("ARTIFACT_IDENTITY_MISMATCH");
  await appendJournal(journalPath, lock.operationId, "BUILT");
  requireProof(await adapters.reconcileSchedulers(candidate), "exclusive", "SCHEDULER_OWNERSHIP_UNVERIFIED");
  await lock.assertOwner();
  await appendJournal(journalPath, lock.operationId, "DRAINING");
  requireProof(await adapters.freezeAdmission(candidate), "frozen", "ADMISSION_NOT_FROZEN");
  const drained = await adapters.drain(candidate);
  requireProof(drained, "writersExited", "WRITER_DRAIN_UNVERIFIED");
  requireProof(drained, "checkpointsDurable", "CHECKPOINTS_UNVERIFIED");
  await appendJournal(journalPath, lock.operationId, "DRAINED");
  requireProof(await adapters.checkResources({ ...candidate, phase: "activation" }), "ok", "RESOURCES_UNAVAILABLE");
  const current = await adapters.inspectCurrent(candidate);
  if (current?.generation !== before.generation &&
      !(current?.generation === null && current?.priorGenerationExited === true))
    throw new Error("RUNTIME_GENERATION_CHANGED");
  await lock.assertOwner();
  await appendJournal(journalPath, lock.operationId, "ACTIVATING");
  await adapters.activate(candidate);
  await appendJournal(journalPath, lock.operationId, "VERIFYING");
  const active = await adapters.verifyActive(candidate);
  for (const key of ["readReady", "writeReady", "writerExclusive", "releaseMatch", "schedulerExclusive"])
    requireProof(active, key, "ACTIVATION_UNVERIFIED");
  if (active.operationId !== lock.operationId || active.sourceSha !== sourceSha)
    throw new Error("ACTIVATION_IDENTITY_MISMATCH");
  if (active.releaseArtifactSha256 !== evidence.releaseArtifactSha256)
    throw new Error("ACTIVATION_ARTIFACT_MISMATCH");
  await lock.assertOwner();
  await appendJournal(journalPath, lock.operationId, "ACTIVE");
  await lock.release();
  return { ok: true, code: "DEPLOYMENT_VERIFIED", operationId: lock.operationId, journalPath };
}
