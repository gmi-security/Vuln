import { readFileSync } from "node:fs";
import { inspectProcess } from "./inspection.mjs";
import { assessReadiness } from "../scripts/testing/controller-readiness.mjs";
import { observeResources, assessResources, compareCapacity } from "./resources.mjs";
import { inspectPm2Service } from "./pm2-inspection.mjs";

const logo = readFileSync(new URL("../docs/assets/branding/vuln-terminal.txt", import.meta.url), "utf8");
const deployment = readFileSync(new URL("../docs/assets/branding/deployment-terminal.txt", import.meta.url), "utf8");

async function probeHealth(url) {
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(3000), redirect: "error", headers: { accept: "application/json" } });
    if (response.status !== 200 || !response.headers.get("content-type")?.startsWith("application/json")) return { ok: false, code: "READINESS_FAILED" };
    const reader = response.body.getReader();
    let length = 0;
    const chunks = [];
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      length += value.length;
      if (length > 16_384) { await reader.cancel(); return { ok: false, code: "HEALTH_INVALID" }; }
      chunks.push(value);
    }
    const health = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    return assessReadiness(health).ready ? { ok: true, code: "READINESS_PASS" } : { ok: false, code: "READINESS_FAILED" };
  } catch { return { ok: false, code: "HEALTH_UNAVAILABLE" }; }
}

export async function inspectHost(command, { config, state, pidRecord, resourcePolicy, evidence,
  checkProcess = inspectProcess, inspectPm2 = inspectPm2Service, observe = observeResources } = {}) {
  if (!["status", "preflight", "diagnose"].includes(command)) throw new Error("INVALID_COMMAND");
  const serviceMode = Boolean(config.serviceUnit);
  let process = serviceMode ? await inspectPm2(config) : await checkProcess(config, state, pidRecord);
  if (serviceMode && process.ok && state?.cwd && state.cwd !== process.cwd)
    process = { ok: false, code: "RELEASE_IDENTITY_MISMATCH" };
  const observedState = state ?? { cwd: process.cwd };
  // Never trust a responsive HTTP service until its PID and release identity match.
  const health = process.ok ? await probeHealth(config.healthUrl) : { ok: false, code: "HEALTH_NOT_PROBED" };
  let snapshot = null;
  let resources = { ok: false, code: "RESOURCE_POLICY_UNCONFIGURED" };
  if (resourcePolicy && process.ok) {
    try {
      snapshot = await observe({ rootPid: serviceMode ? process.supervisorPid : pidRecord.pid,
        filesystemPath: observedState.cwd });
      resources = assessResources(snapshot, resourcePolicy, { artifactArchitecture: state?.architecture });
    } catch { resources = { ok: false, code: "RESOURCE_OBSERVATION_INVALID" }; }
  } else if (resourcePolicy) resources = { ok: false, code: "RESOURCE_NOT_OBSERVED" };
  const capacityChanges = snapshot ? compareCapacity(state?.resources, snapshot) : [];
  const blockers = command === "preflight" ?
    [...(evidence?.ok ? [] : ["CI_EVIDENCE_UNVERIFIED"]),
      "WORKER_DRAIN_UNVERIFIED", "ACTIVATION_NOT_IMPLEMENTED"] : [];
  if (capacityChanges.includes("HOST_REBOOTED")) blockers.push("REBOOT_RECONCILIATION_REQUIRED");
  return { command, ok: process.ok && health.ok && resources.ok && blockers.length === 0,
    releaseSha: state?.sha, process, health, resources,
    ...(command === "preflight" ? { evidence: evidence?.ok ? {
      ok: true, code: evidence.code, sourceSha: evidence.sourceSha, runId: evidence.runId,
      attempt: evidence.attempt } : { ok: false, code: evidence?.code ?? "CI_EVIDENCE_UNVERIFIED" } } : {}),
    capacity: snapshot, capacityChanges, blockers };
}

export function renderReport(report, { json = false, interactive = false } = {}) {
  if (json) return JSON.stringify(report) + "\n";
  const block = art => art.endsWith("\n") ? art : art + "\n";
  const prefix = interactive ? block(logo) + (report.command === "deploy" ? block(deployment) : "") : "VULN\n";
  const rows = [report.process, report.health, report.resources, report.evidence].filter(Boolean).map(row =>
    `[${row.ok ? "PASS" : "FAIL"}] ${row.code}`);
  return `${prefix}${report.command.toUpperCase()}\n${report.releaseSha ? `Release assertion: ${report.releaseSha}\n` : ""}${rows.join("\n")}\n${report.capacityChanges?.map(code => `[WARN] ${code}\n`).join("") ?? ""}${report.blockers?.map(code => `[WARN] ${code}`).join("\n") ?? ""}\n`;
}
