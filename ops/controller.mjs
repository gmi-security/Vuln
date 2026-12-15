import { readFileSync } from "node:fs";
import { inspectProcess } from "./inspection.mjs";
import { assessReadiness } from "../scripts/testing/controller-readiness.mjs";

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

export async function inspectHost(command, { config, state, pidRecord, checkProcess = inspectProcess } = {}) {
  if (!["status", "preflight", "diagnose"].includes(command)) throw new Error("INVALID_COMMAND");
  const process = await checkProcess(config, state, pidRecord);
  // Never trust a responsive HTTP service until its PID and release identity match.
  const health = process.ok ? await probeHealth(config.healthUrl) : { ok: false, code: "HEALTH_NOT_PROBED" };
  const blockers = command === "preflight" ?
    ["CI_EVIDENCE_UNVERIFIED", "WORKER_DRAIN_UNVERIFIED", "ACTIVATION_NOT_IMPLEMENTED"] : [];
  return { command, ok: process.ok && health.ok && blockers.length === 0,
    releaseSha: state.sha, process, health, blockers };
}

export function renderReport(report, { json = false, interactive = false } = {}) {
  if (json) return JSON.stringify(report) + "\n";
  const block = art => art.endsWith("\n") ? art : art + "\n";
  const prefix = interactive ? block(logo) + (report.command === "deploy" ? block(deployment) : "") : "VULN\n";
  const rows = [report.process, report.health].filter(Boolean).map(row =>
    `[${row.ok ? "PASS" : "FAIL"}] ${row.code}`);
  return `${prefix}${report.command.toUpperCase()}\n${report.releaseSha ? `Release assertion: ${report.releaseSha}\n` : ""}${rows.join("\n")}\n${report.blockers?.map(code => `[WARN] ${code}`).join("\n") ?? ""}\n`;
}
