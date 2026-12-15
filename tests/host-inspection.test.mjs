import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, symlink, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { inspectProcess, parseControllerConfig, readProtectedJson } from "../ops/inspection.mjs";

const sha = "a".repeat(40);

test("protected configuration rejects writable files and symlinks", { skip: process.platform === "win32" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-control-"));
  try {
    const path = join(root, "config.json");
    await writeFile(path, '{"version":1}', { mode: 0o600 });
    assert.deepEqual(await readProtectedJson(path, { anchor: root, ownerUid: process.getuid?.() }), { version: 1 });
    await assert.rejects(() => readProtectedJson(path, { anchor: root, ownerUid: -1 }), /UNPROTECTED_FILE/);
    await rm(path);
    await symlink(join(root, "missing"), path);
    await assert.rejects(() => readProtectedJson(path, { anchor: root, ownerUid: process.getuid?.() }), /UNPROTECTED_FILE/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("configuration rejects unknown fields and remote health probes", () => {
  const valid = { version: 1, stateFile: "/state", pidFile: "/pid", runtimeUid: 1000,
    nodeExecutable: "/usr/bin/node", entrypoint: "scripts/start-app.mjs",
    healthUrl: "http://127.0.0.1:3000/api/health" };
  assert.deepEqual(parseControllerConfig(valid), valid);
  assert.equal(parseControllerConfig({ ...valid, resourcePolicyFile: "/policy" }).resourcePolicyFile, "/policy");
  assert.equal(parseControllerConfig({ ...valid, evidenceProposalFile: "/proof.json",
    evidenceCredentialFile: "/token.json" }).evidenceProposalFile, "/proof.json");
  assert.throws(() => parseControllerConfig({ ...valid, evidenceProposalFile: "/proof.json" }), /INVALID_CONFIG/);
  assert.throws(() => parseControllerConfig({ ...valid, resourcePolicyFile: "relative" }), /INVALID_CONFIG/);
  assert.equal(parseControllerConfig({ ...valid, runtimeUid: 0 }).runtimeUid, 0);
  assert.throws(() => parseControllerConfig({ ...valid, extra: true }), /INVALID_CONFIG/);
  assert.throws(() => parseControllerConfig({ ...valid, healthUrl: "http://example.com/api/health" }), /INVALID_CONFIG/);
  const service = { version: 1, serviceUnit: "pm2-root.service", runtimeUid: 0,
    nodeExecutable: "/usr/bin/node", entrypoint: "scripts/start-app.mjs",
    healthUrl: "http://127.0.0.1:3000/api/health" };
  assert.deepEqual(parseControllerConfig(service), service);
  assert.throws(() => parseControllerConfig({ ...service, serviceUnit: "pm2-root.service --user" }), /INVALID_CONFIG/);
});

test("process identity binds PID start time, owner, executable, entrypoint and release cwd", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-proc-"));
  try {
    const proc = join(root, "42");
    const cwd = join(root, "release");
    const executable = join(root, "node");
    await mkdir(proc);
    await mkdir(cwd);
    await writeFile(executable, "");
    await writeFile(join(proc, "stat"), `42 (node worker) S ${Array(18).fill("0").join(" ")} 98765 0\n`);
    await writeFile(join(proc, "status"), "Name:\tnode\nUid:\t1000\t1000\t1000\t1000\n");
    await writeFile(join(proc, "cmdline"), Buffer.from(`node\0${join(cwd, "scripts", "start-app.mjs")}\0`));
    const readLink = async path => path.endsWith("cwd") ? cwd : executable;
    const config = { runtimeUid: 1000, nodeExecutable: executable, entrypoint: "scripts/start-app.mjs" };
    const state = { version: 1, sha, cwd };
    assert.deepEqual(await inspectProcess(config, state, { pid: 42, startTicks: "98765" }, { procRoot: root, readLink }),
      { ok: true, code: "PROCESS_MATCH" });
    assert.equal((await inspectProcess(config, state, { pid: 42, startTicks: "98766" }, { procRoot: root, readLink })).code, "PROCESS_IDENTITY_MISMATCH");
    assert.equal((await inspectProcess({ ...config, runtimeUid: 1001 }, state, { pid: 42, startTicks: "98765" }, { procRoot: root, readLink })).code, "PROCESS_IDENTITY_MISMATCH");
    assert.equal((await inspectProcess(config, { ...state, cwd: join(root, "other") }, { pid: 42, startTicks: "98765" }, { procRoot: root, readLink })).code, "PROCESS_IDENTITY_MISMATCH");
    assert.equal((await inspectProcess(config, { ...state, version: 2 }, { pid: 42, startTicks: "98765" }, { procRoot: root, readLink })).code, "PROCESS_RECORD_INVALID");
    await writeFile(join(proc, "cmdline"), Buffer.from(`node\0-e\0console.log(1)\0${join(cwd, "scripts", "start-app.mjs")}\0`));
    assert.equal((await inspectProcess(config, state, { pid: 42, startTicks: "98765" }, { procRoot: root, readLink })).code, "PROCESS_IDENTITY_MISMATCH");
  } finally { await rm(root, { recursive: true, force: true }); }
});
