import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { inspectHost, renderReport } from "../ops/controller.mjs";

const resourceSnapshot = { architecture: "x64", cpu: { host: 8, effective: 4 },
  memoryMiB: { effectiveTotal: 8192, effectiveAvailable: 6144 },
  storageMiB: { total: 100000, available: 20000 }, runtime: { processCount: 3, rssMiB: 600 } };
const resourcePolicy = { version: 1, minCpu: 2, runtimeCpuReserve: 2, maxBuildWorkers: 8,
  buildMemoryMiB: 2048, hydrationMemoryMiB: 1024, runtimeGrowthMiB: 512, memoryReserveMiB: 512,
  buildDiskMiB: 4096, rollbackDiskMiB: 4096, diskReserveMiB: 1024,
  nodeHeapMiB: { web: 1024, worker: 2048, summary: 512, build: 1024 } };

const ready = { readReady: true, writeReady: true,
  persistence: { enabled: true, dbReachable: true, blocked: false } };

async function server(body, status = 200) {
  const http = createServer((_, response) => {
    response.writeHead(status, { "content-type": "application/json" });
    response.end(JSON.stringify(body));
  });
  await new Promise(resolve => http.listen(0, "127.0.0.1", resolve));
  return { http, url: `http://127.0.0.1:${http.address().port}/api/health` };
}

test("status observes process and persistent readiness without authorizing deployment", async () => {
  const { http, url } = await server(ready);
  try {
    const input = { config: { healthUrl: url }, state: { sha: "a".repeat(40), architecture: "x64",
      resources: { ...resourceSnapshot, cpu: { host: 2, effective: 2 } } }, pidRecord: { pid: 42 },
      resourcePolicy, observe: async () => resourceSnapshot,
      checkProcess: async () => ({ ok: true, code: "PROCESS_MATCH" }) };
    const status = await inspectHost("status", input);
    assert.equal(status.ok, true);
    assert.equal(status.releaseSha, "a".repeat(40));
    assert.equal(status.process.code, "PROCESS_MATCH");
    assert.equal(status.health.code, "READINESS_PASS");
    assert.equal(status.resources.code, "RESOURCES_READY");
    assert.deepEqual(status.capacityChanges, ["CPU_CAPACITY_CHANGED"]);
    const preflight = await inspectHost("preflight", input);
    assert.equal(preflight.ok, false);
    assert.deepEqual(preflight.blockers, ["CI_EVIDENCE_UNVERIFIED", "WORKER_DRAIN_UNVERIFIED", "ACTIVATION_NOT_IMPLEMENTED"]);
    const evidenced = await inspectHost("preflight", { ...input, evidence: { ok: true,
      code: "CI_EVIDENCE_VERIFIED", sourceSha: "b".repeat(40), runId: 42, attempt: 2,
      token: "must-not-render" } });
    assert.deepEqual(evidenced.blockers, ["WORKER_DRAIN_UNVERIFIED", "ACTIVATION_NOT_IMPLEMENTED"]);
    assert.equal(evidenced.evidence.code, "CI_EVIDENCE_VERIFIED");
    assert.equal(renderReport(evidenced, { json: true }).includes("must-not-render"), false);
  } finally { await new Promise(resolve => http.close(resolve)); }
});

test("resource failures block preflight and are visible in every read-only command", async () => {
  const { http, url } = await server(ready);
  try {
    const input = { config: { healthUrl: url }, state: { sha: "a".repeat(40), architecture: "x64" },
      pidRecord: { pid: 42 }, resourcePolicy,
      observe: async () => ({ ...resourceSnapshot, memoryMiB: { ...resourceSnapshot.memoryMiB, effectiveAvailable: 100 } }),
      checkProcess: async () => ({ ok: true, code: "PROCESS_MATCH" }) };
    for (const command of ["status", "preflight", "diagnose"]) {
      const report = await inspectHost(command, input);
      assert.equal(report.ok, false);
      assert.equal(report.resources.code, "INSUFFICIENT_MEMORY");
    }
  } finally { await new Promise(resolve => http.close(resolve)); }
});

test("service mode inspects existing PM2 topology without requiring an asserted release state", async () => {
  const { http, url } = await server({ ...ready, writeReady: false });
  try {
    const report = await inspectHost("diagnose", { config: { serviceUnit: "pm2-root.service", healthUrl: url },
      resourcePolicy, inspectPm2: async () => ({ ok: true, code: "PM2_TOPOLOGY_MATCH", supervisorPid: 101,
        cwd: "/release", roles: { worker: 102, web: 103 } }), observe: async () => resourceSnapshot });
    assert.equal(report.process.code, "PM2_TOPOLOGY_MATCH");
    assert.equal(report.health.code, "READINESS_FAILED");
    assert.equal(report.resources.code, "ARTIFACT_ARCHITECTURE_UNVERIFIED");
    assert.equal(report.capacity.runtime.processCount, 3);
    assert.equal(report.ok, false);
  } finally { await new Promise(resolve => http.close(resolve)); }
});

test("a changed boot identity requires reconciliation before readiness can pass", async () => {
  const { http, url } = await server(ready);
  try {
    const report = await inspectHost("status", { config: { healthUrl: url },
      state: { sha: "a".repeat(40), cwd: "/release", architecture: "x64",
        resources: { ...resourceSnapshot, bootId: "old" } }, pidRecord: { pid: 42 }, resourcePolicy,
      observe: async () => ({ ...resourceSnapshot, bootId: "new" }),
      checkProcess: async () => ({ ok: true, code: "PROCESS_MATCH" }) });
    assert.deepEqual(report.capacityChanges, ["HOST_REBOOTED"]);
    assert.ok(report.blockers.includes("REBOOT_RECONCILIATION_REQUIRED"));
    assert.equal(report.ok, false);
  } finally { await new Promise(resolve => http.close(resolve)); }
});

test("service mode refuses a protected state assertion for a different working directory", async () => {
  const report = await inspectHost("diagnose", { config: { serviceUnit: "pm2-root.service", healthUrl: "http://127.0.0.1:1/api/health" },
    state: { cwd: "/different", sha: "a".repeat(40) }, inspectPm2: async () => ({ ok: true,
      code: "PM2_TOPOLOGY_MATCH", cwd: "/release", supervisorPid: 101 }), resourcePolicy });
  assert.equal(report.process.code, "RELEASE_IDENTITY_MISMATCH");
  assert.equal(report.health.code, "HEALTH_NOT_PROBED");
  assert.equal(report.ok, false);
});

test("diagnose reports an unavailable process and refuses an unrelated healthy endpoint", async () => {
  const { http, url } = await server(ready);
  try {
    const report = await inspectHost("diagnose", { config: { healthUrl: url }, state: { sha: "a".repeat(40) },
      pidRecord: { pid: 42 }, checkProcess: async () => ({ ok: false, code: "PROCESS_IDENTITY_MISMATCH" }) });
    assert.equal(report.ok, false);
    assert.equal(report.health.code, "HEALTH_NOT_PROBED");
  } finally { await new Promise(resolve => http.close(resolve)); }
});

test("interactive output preserves VULN artwork while JSON output has no decoration", () => {
  const report = { command: "status", ok: false, process: { code: "PROCESS_UNAVAILABLE" },
    health: { code: "HEALTH_NOT_PROBED" }, blockers: [] };
  const art = readFileSync(new URL("../docs/assets/branding/vuln-terminal.txt", import.meta.url), "utf8");
  assert.ok(renderReport(report, { interactive: true }).startsWith(art));
  assert.match(renderReport({ ...report, releaseSha: "a".repeat(40) }, { interactive: true }), /a{40}/);
  const json = renderReport(report, { json: true });
  assert.deepEqual(JSON.parse(json), report);
  assert.equal(json.includes("___"), false);
  const deployArt = readFileSync(new URL("../docs/assets/branding/deployment-terminal.txt", import.meta.url), "utf8");
  const deployOutput = renderReport({ ...report, command: "deploy" }, { interactive: true });
  assert.ok(deployOutput.startsWith(art));
  assert.ok(deployOutput.indexOf(deployArt) >= art.length);
});

test("CLI emits one structured refusal and rejects unsafe command options", () => {
  const cli = new URL("../ops/vuln.mjs", import.meta.url);
  const result = spawnSync(process.execPath, [fileURLToPath(cli), "status", "--json"], { encoding: "utf8" });
  assert.notEqual(result.status, 0);
  const report = JSON.parse(result.stdout);
  assert.equal(report.ok, false);
  assert.match(report.code, /^(HOST_UNSUPPORTED|UNPROTECTED_FILE)$/);
  assert.equal(result.stdout.includes("___"), false);
  const invalid = spawnSync(process.execPath, [fileURLToPath(cli), "deploy", "--force"], { encoding: "utf8" });
  assert.equal(invalid.status, 2);
});
