import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { inspectHost, renderReport } from "../ops/controller.mjs";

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
    const input = { config: { healthUrl: url }, state: { sha: "a".repeat(40) }, pidRecord: { pid: 42 },
      checkProcess: async () => ({ ok: true, code: "PROCESS_MATCH" }) };
    const status = await inspectHost("status", input);
    assert.equal(status.ok, true);
    assert.equal(status.releaseSha, "a".repeat(40));
    assert.equal(status.process.code, "PROCESS_MATCH");
    assert.equal(status.health.code, "READINESS_PASS");
    const preflight = await inspectHost("preflight", input);
    assert.equal(preflight.ok, false);
    assert.deepEqual(preflight.blockers, ["CI_EVIDENCE_UNVERIFIED", "WORKER_DRAIN_UNVERIFIED", "ACTIVATION_NOT_IMPLEMENTED"]);
  } finally { await new Promise(resolve => http.close(resolve)); }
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
