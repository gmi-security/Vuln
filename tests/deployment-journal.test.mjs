import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, readFile, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beginJournal, appendJournal, inspectJournal } from "../ops/journal.mjs";

const evidence = { treeSha: "b".repeat(40), runId: 42, attempt: 2,
  releaseArtifactSha256: "c".repeat(64) };

test("journal records a bounded deployment sequence and requires reconciliation after interruption", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-journal-"));
  try {
    const path = join(root, "journal");
    await beginJournal(path, { operationId: "a".repeat(36), sourceSha: "a".repeat(40) }, { anchor: root, ownerUid: null });
    assert.deepEqual(await inspectJournal(path), { ok: false, code: "RECOVERY_REQUIRED", phase: "PREPARED", sequence: 0 });
    await appendJournal(path, "a".repeat(36), "EVIDENCE_VERIFIED", evidence);
    assert.deepEqual((await inspectJournal(path)).evidence, evidence);
    await appendJournal(path, "a".repeat(36), "BUILT");
    await appendJournal(path, "a".repeat(36), "DRAINING");
    await appendJournal(path, "a".repeat(36), "DRAINED");
    await appendJournal(path, "a".repeat(36), "ACTIVATING");
    assert.equal((await inspectJournal(path)).code, "RECOVERY_REQUIRED");
    await appendJournal(path, "a".repeat(36), "VERIFYING");
    await appendJournal(path, "a".repeat(36), "ACTIVE");
    assert.deepEqual(await inspectJournal(path), { ok: true, code: "TRANSACTION_COMPLETE",
      phase: "ACTIVE", sequence: 7, evidence });
    await assert.rejects(() => appendJournal(path, "a".repeat(36), "DRAINING"), /JOURNAL_TRANSITION_INVALID/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("a stopped activation remains a recovery task", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-journal-"));
  try {
    const path = join(root, "journal");
    await beginJournal(path, { operationId: "a".repeat(36), sourceSha: "a".repeat(40) }, { anchor: root, ownerUid: null });
    await appendJournal(path, "a".repeat(36), "STOPPED");
    assert.deepEqual(await inspectJournal(path), { ok: false, code: "RECOVERY_REQUIRED", phase: "STOPPED", sequence: 1 });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("journal rejects changed owner and tampered records", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-journal-"));
  try {
    const path = join(root, "journal");
    await beginJournal(path, { operationId: "a".repeat(36), sourceSha: "a".repeat(40) }, { anchor: root, ownerUid: null });
    await assert.rejects(() => appendJournal(path, "b".repeat(36), "BUILT"), /JOURNAL_OWNER_MISMATCH/);
    const record = join(path, "000000.json");
    const original = await readFile(record, "utf8");
    await writeFile(record, original.replace("PREPARED", "ACTIVE"));
    assert.equal((await inspectJournal(path)).code, "JOURNAL_INVALID");
    await assert.rejects(() => appendJournal(path, "a".repeat(36), "BUILT"), /JOURNAL_INVALID/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("journal binds CI evidence before build and rejects changed proof", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-journal-"));
  try {
    const path = join(root, "journal");
    const owner = "a".repeat(36);
    await beginJournal(path, { operationId: owner, sourceSha: "a".repeat(40) },
      { anchor: root, ownerUid: null });
    await assert.rejects(() => appendJournal(path, owner, "EVIDENCE_VERIFIED",
      { ...evidence, attempt: 0 }), /JOURNAL_INPUT_INVALID/);
    assert.equal((await inspectJournal(path)).phase, "PREPARED");
    await appendJournal(path, owner, "EVIDENCE_VERIFIED", evidence);
    const proofPath = join(path, "000001.json");
    const proof = await readFile(proofPath, "utf8");
    await writeFile(proofPath, proof.replace('"attempt":2', '"attempt":3'));
    assert.equal((await inspectJournal(path)).code, "JOURNAL_INVALID");
  } finally { await rm(root, { recursive: true, force: true }); }
});
