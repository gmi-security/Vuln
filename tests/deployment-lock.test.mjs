import test from "node:test";
import assert from "node:assert/strict";
import { chmod, mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { acquireDeploymentLock } from "../ops/lock.mjs";

test("only one operation owns the deployment lock and release permits the next", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-lock-"));
  try {
    await chmod(root, 0o700);
    const path = join(root, "deploy.lock");
    const first = await acquireDeploymentLock(path, { ownerUid: null, anchor: root });
    const owner = JSON.parse(await readFile(join(path, "owner.json"), "utf8"));
    assert.match(owner.operationId, /^[a-f0-9-]{36}$/);
    await assert.rejects(() => acquireDeploymentLock(path, { ownerUid: null, anchor: root }), /OPERATION_BUSY/);
    await first.release();
    const second = await acquireDeploymentLock(path, { ownerUid: null, anchor: root });
    await second.release();
    await assert.rejects(() => stat(path), { code: "ENOENT" });
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("changed owner record cannot release or steal an existing lock", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-lock-"));
  try {
    await chmod(root, 0o700);
    const path = join(root, "deploy.lock");
    const lock = await acquireDeploymentLock(path, { ownerUid: null, anchor: root });
    await writeFile(join(path, "owner.json"), JSON.stringify({ operationId: "tampered" }));
    await assert.rejects(() => lock.release(), /LOCK_OWNERSHIP_CHANGED/);
    await assert.rejects(() => acquireDeploymentLock(path, { ownerUid: null, anchor: root }), /OPERATION_BUSY/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("lock path must remain beneath its reviewed protected anchor", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-lock-"));
  try {
    await assert.rejects(() => acquireDeploymentLock(join(tmpdir(), `${root.split(/[\\/]/).at(-1)}-outside.lock`),
      { ownerUid: null, anchor: root }), /UNPROTECTED_LOCK_PARENT/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
