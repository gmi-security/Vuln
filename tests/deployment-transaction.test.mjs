import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readdir, rm, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runDeploymentTransaction } from "../ops/transaction.mjs";
import { inspectJournal } from "../ops/journal.mjs";

const sha = "a".repeat(40);
const artifactDigest = "c".repeat(64);
const adapters = () => ({ verifyEvidence: async ({ sourceSha }) => ({ trusted: true, sourceSha,
  treeSha: "b".repeat(40), runId: 42, attempt: 2, releaseArtifactSha256: artifactDigest }),
  inspectCurrent: async () => ({ generation: "old-generation" }),
  checkResources: async () => ({ ok: true }),
  build: async ({ sourceSha }) => ({ path: join(tmpdir(), "vuln-candidate"), sourceSha,
    digest: artifactDigest }),
  verifyArtifact: async ({ sourceSha, release }) => ({ ok: Boolean(release?.path), sourceSha,
    digest: artifactDigest }),
  reconcileSchedulers: async () => ({ exclusive: true }),
  freezeAdmission: async () => ({ frozen: true }),
  drain: async () => ({ writersExited: true, checkpointsDurable: true }),
  activate: async () => {}, verifyActive: async ({ operationId, sourceSha }) => ({ readReady: true, writeReady: true,
    writerExclusive: true, releaseMatch: true, schedulerExclusive: true, operationId, sourceSha,
    releaseArtifactSha256: artifactDigest }) });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "vuln-transaction-"));
  const journalRoot = join(root, "journals");
  await mkdir(journalRoot, { mode: 0o700 });
  return { root, journalRoot, lockPath: join(root, "lock"), sourceSha: sha, anchor: root, ownerUid: null };
}

test("verified transaction advances the journal and releases its exclusive lock", async () => {
  const f = await fixture();
  try {
    const result = await runDeploymentTransaction({ ...f, adapters: adapters() });
    assert.equal(result.code, "DEPLOYMENT_VERIFIED");
    assert.equal((await inspectJournal(result.journalPath)).phase, "ACTIVE");
    assert.deepEqual(await readdir(f.root), ["journals"]);
  } finally { await rm(f.root, { recursive: true, force: true }); }
});

test("each failed operation leaves a locked journal requiring reconciliation", async () => {
  for (const failed of ["verifyEvidence", "build", "verifyArtifact", "reconcileSchedulers",
    "freezeAdmission", "drain", "activate", "verifyActive"]) {
    const f = await fixture();
    try {
      const steps = adapters();
      steps[failed] = async () => { throw new Error("INJECTED_FAILURE"); };
      await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }), /INJECTED_FAILURE/);
      assert.ok((await readdir(f.root)).includes("lock"), failed);
      const journals = await readdir(f.journalRoot);
      assert.equal(journals.length, 1);
      const journal = await inspectJournal(join(f.journalRoot, journals[0]));
      assert.equal(journal.code, "RECOVERY_REQUIRED");
      if (failed === "freezeAdmission") assert.equal(journal.phase, "DRAINING");
    } finally { await rm(f.root, { recursive: true, force: true }); }
  }
});

test("concurrent attempt cannot enter while first transaction owns the lock", async () => {
  const f = await fixture();
  let entered, resume;
  const blocked = new Promise(resolve => { entered = resolve; });
  const paused = new Promise(resolve => { resume = resolve; });
  try {
    const steps = adapters();
    const originalBuild = steps.build;
    steps.build = async context => { entered(); await paused; return originalBuild(context); };
    const first = runDeploymentTransaction({ ...f, adapters: steps });
    await blocked;
    await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: adapters() }), /OPERATION_BUSY/);
    resume();
    assert.equal((await first).ok, true);
  } finally { resume?.(); await rm(f.root, { recursive: true, force: true }); }
});

test("resource and generation changes before activation retain the lock", async () => {
  for (const changed of ["resources", "generation"]) {
    const f = await fixture();
    try {
      const steps = adapters();
      if (changed === "resources") steps.checkResources = async ({ phase }) => ({ ok: phase === "build" });
      else { let reads = 0; steps.inspectCurrent = async () => ({ generation: ++reads === 1 ? "old" : "new" }); }
      await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }),
        changed === "resources" ? /RESOURCES_UNAVAILABLE/ : /RUNTIME_GENERATION_CHANGED/);
      assert.ok((await readdir(f.root)).includes("lock"));
    } finally { await rm(f.root, { recursive: true, force: true }); }
  }
});

test("expected old-generation exit is distinct from unexpected replacement", async () => {
  const f = await fixture();
  try {
    const steps = adapters();
    let reads = 0;
    steps.inspectCurrent = async () => ++reads === 1 ? { generation: "old" } :
      { generation: null, priorGenerationExited: true };
    assert.equal((await runDeploymentTransaction({ ...f, adapters: steps })).ok, true);
  } finally { await rm(f.root, { recursive: true, force: true }); }
});

test("evidence and active verification must match this source and operation", async () => {
  for (const mismatch of ["evidence", "active"]) {
    const f = await fixture();
    try {
      const steps = adapters();
      if (mismatch === "evidence") steps.verifyEvidence = async () => ({ trusted: true, sourceSha: "b".repeat(40) });
      else steps.verifyActive = async () => ({ readReady: true, writeReady: true, writerExclusive: true,
        releaseMatch: true, schedulerExclusive: true, operationId: "wrong", sourceSha: sha });
      await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }),
        mismatch === "evidence" ? /CI_SOURCE_MISMATCH/ : /ACTIVATION_IDENTITY_MISMATCH/);
      assert.ok((await readdir(f.root)).includes("lock"));
    } finally { await rm(f.root, { recursive: true, force: true }); }
  }
});

test("artifact and active release must match the digest authenticated for this transaction", async () => {
  for (const phase of ["artifact", "active"]) {
    const f = await fixture();
    try {
      const steps = adapters();
      if (phase === "artifact") steps.verifyArtifact = async () => ({ ok: true, sourceSha: sha,
        digest: "d".repeat(64) });
      else steps.verifyActive = async ({ operationId, sourceSha }) => ({ readReady: true,
        writeReady: true, writerExclusive: true, releaseMatch: true, schedulerExclusive: true,
        operationId, sourceSha, releaseArtifactSha256: "d".repeat(64) });
      await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }),
        phase === "artifact" ? /ARTIFACT_IDENTITY_MISMATCH/ : /ACTIVATION_ARTIFACT_MISMATCH/);
      assert.ok((await readdir(f.root)).includes("lock"));
    } finally { await rm(f.root, { recursive: true, force: true }); }
  }
});

test("build publication identity is fixed before drain or activation", async () => {
  const f = await fixture();
  let drained = false;
  try {
    const steps = adapters();
    steps.build = async () => ({ path: join(f.root, "candidate"), sourceSha: sha,
      digest: "d".repeat(64) });
    steps.drain = async () => { drained = true; return { writersExited: true, checkpointsDurable: true }; };
    await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }), /BUILD_IDENTITY_MISMATCH/);
    assert.equal(drained, false);
    assert.ok((await readdir(f.root)).includes("lock"));
  } finally { await rm(f.root, { recursive: true, force: true }); }
});

test("changed lock ownership prevents activation", async () => {
  const f = await fixture();
  let activated = false;
  try {
    const steps = adapters();
    steps.drain = async () => {
      const path = join(f.lockPath, "owner.json");
      const owner = JSON.parse(await readFile(path, "utf8"));
      await writeFile(path, JSON.stringify({ ...owner, operationId: "b".repeat(36) }));
      return { writersExited: true, checkpointsDurable: true };
    };
    steps.activate = async () => { activated = true; };
    await assert.rejects(() => runDeploymentTransaction({ ...f, adapters: steps }), /LOCK_OWNERSHIP_CHANGED/);
    assert.equal(activated, false);
  } finally { await rm(f.root, { recursive: true, force: true }); }
});
