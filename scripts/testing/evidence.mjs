import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const bytes = readFileSync(new URL("../../ops/validation-contract.json", import.meta.url));
const contract = JSON.parse(bytes);
const contractSha256 = createHash("sha256").update(bytes).digest("hex");
const reject = code => ({ ok: false, code });

// expected must come from authenticated GitHub API metadata and an independently
// verified source/artifact inventory. A report alone is never deployment proof.
export function assessEvidenceReport(report, expected, { now = Date.now(), maxAgeMs = 24 * 60 * 60 * 1000 } = {}) {
  if (!report || !expected || typeof report !== "object" || typeof expected !== "object") return reject("EVIDENCE_INVALID");
  if (report.version !== contract.version || report.contractSha256 !== contractSha256) return reject("EVIDENCE_CONTRACT_MISMATCH");
  const identity = ["repository", "commitSha", "treeSha", "lockfileSha256", "workflow", "job", "runId", "attempt", "artifactSha256"];
  if (expected.repository !== "gmi-security/Vuln" || !/^[a-f0-9]{40}$/.test(expected.commitSha ?? "") ||
      !/^[a-f0-9]{40}$/.test(expected.treeSha ?? "") || !/^[a-f0-9]{64}$/.test(expected.lockfileSha256 ?? "") ||
      !/^[a-f0-9]{64}$/.test(expected.artifactSha256 ?? "") || !Number.isSafeInteger(expected.runId) || expected.runId < 1 ||
      !Number.isSafeInteger(expected.attempt) || expected.attempt < 1 || !expected.workflow || !expected.job) return reject("EVIDENCE_INVALID");
  if (identity.some(key => report[key] !== expected[key])) return reject("EVIDENCE_IDENTITY_MISMATCH");
  if (report.profile !== "ci" || report.platform !== "linux" || report.ok !== true) return reject("INCOMPLETE_CI_PROFILE");
  const completed = Date.parse(report.completedAt);
  if (!Number.isFinite(completed) || completed > now + 5 * 60 * 1000 || now - completed > maxAgeMs) return reject("EVIDENCE_EXPIRED");
  if (!Array.isArray(report.stages) || report.stages.length !== contract.stages.length ||
      new Set(report.stages.map(row => row?.id)).size !== contract.stages.length ||
      contract.stages.some((stage, index) => report.stages[index]?.id !== stage.id)) return reject("REQUIRED_COVERAGE_MISSING");
  for (const [index, stage] of contract.stages.entries()) {
    const row = report.stages[index];
    if (row.status !== "PASS" || !Number.isSafeInteger(row.skipped) || row.skipped !== 0) return reject("REQUIRED_COVERAGE_SKIPPED");
    if (!Number.isSafeInteger(row.testCount) || row.testCount < (stage.requiresTests ? 1 : 0)) return reject("REQUIRED_TESTS_EMPTY");
  }
  if (!report.gates || contract.gates.some(gate => report.gates[gate] !== "PASS")) return reject("MANDATORY_GATE_FAILED");
  return { ok: true, code: "OK" };
}
