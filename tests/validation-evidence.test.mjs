import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { assessEvidenceReport } from "../scripts/testing/evidence.mjs";

const contract = JSON.parse(readFileSync(new URL("../ops/validation-contract.json", import.meta.url)));
const digest = createHash("sha256").update(readFileSync(new URL("../ops/validation-contract.json", import.meta.url))).digest("hex");
const sha = "a".repeat(40);
const tree = "b".repeat(40);
const lock = "c".repeat(64);
const artifact = "d".repeat(64);
const now = Date.parse("2026-12-15T12:00:00Z");

function fixture() {
  const expected = { repository: "gmi-security/Vuln", commitSha: sha, treeSha: tree,
    lockfileSha256: lock, workflow: "VULN Application Validation", job: "validate",
    runId: 123, attempt: 2, releaseArtifactSha256: artifact };
  const report = { version: 1, ...expected, contractSha256: digest,
    profile: "ci", platform: "linux", completedAt: "2026-12-15T11:00:00Z", ok: true,
    stages: contract.stages.map(({ id, requiresTests }) =>
      ({ id, status: "PASS", testCount: requiresTests ? 1 : 0, skipped: 0 })),
    gates: Object.fromEntries(contract.gates.map(id => [id, "PASS"])) };
  return { expected, report };
}

test("complete exact-source Linux evidence passes report assessment", () => {
  const { expected, report } = fixture();
  assert.deepEqual(assessEvidenceReport(report, expected, { now }), { ok: true, code: "OK" });
});

test("missing, skipped and empty mandatory coverage is rejected", () => {
  const { expected, report } = fixture();
  report.stages.pop();
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "REQUIRED_COVERAGE_MISSING");
  report.stages = fixture().report.stages;
  report.stages.find(row => row.testCount).testCount = 0;
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "REQUIRED_TESTS_EMPTY");
  report.stages = fixture().report.stages;
  report.stages[0].skipped = 1;
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "REQUIRED_COVERAGE_SKIPPED");
});

test("wrong source, attempt, artifact or contract is rejected", () => {
  for (const field of ["commitSha", "treeSha", "lockfileSha256", "attempt", "releaseArtifactSha256", "workflow"]) {
    const { expected, report } = fixture();
    report[field] = field === "attempt" ? 1 : "wrong";
    assert.equal(assessEvidenceReport(report, expected, { now }).code, "EVIDENCE_IDENTITY_MISMATCH", field);
  }
  const { expected, report } = fixture();
  report.contractSha256 = "e".repeat(64);
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "EVIDENCE_CONTRACT_MISMATCH");
});

test("failed gates, partial profile and expired reports never authorize", () => {
  for (const gate of contract.gates) {
    const { expected, report } = fixture();
    report.gates[gate] = "SKIP";
    assert.equal(assessEvidenceReport(report, expected, { now }).code, "MANDATORY_GATE_FAILED", gate);
  }
  const { expected, report } = fixture();
  report.profile = "local";
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "INCOMPLETE_CI_PROFILE");
  report.profile = "ci";
  report.completedAt = "2026-12-01T11:00:00Z";
  assert.equal(assessEvidenceReport(report, expected, { now }).code, "EVIDENCE_EXPIRED");
});
