import test from "node:test";
import assert from "node:assert/strict";
import { verifyNodeTestReport } from "../scripts/testing/verify-node-test-report.mjs";

const report = "TAP version 13\n1..2\n# tests 2\n# pass 2\n# fail 0\n# skipped 0\n";
test("Linux controller gate requires complete TAP coverage with no skips", () => {
  assert.deepEqual(verifyNodeTestReport(report, 2), { tests: 2, pass: 2, fail: 0, skipped: 0 });
  assert.throws(() => verifyNodeTestReport(report, 3), /TEST_REPORT_INCOMPLETE/);
  assert.throws(() => verifyNodeTestReport(report.replace("# skipped 0", "# skipped 1")), /TEST_REPORT_INCOMPLETE/);
  assert.throws(() => verifyNodeTestReport(report.replace("# fail 0", "# fail 1")), /TEST_REPORT_INCOMPLETE/);
  assert.throws(() => verifyNodeTestReport(report.replace("# pass 2", "# pass 1")), /TEST_REPORT_INCOMPLETE/);
  assert.throws(() => verifyNodeTestReport(report.replace("# tests 2", "")), /TEST_REPORT_INCOMPLETE/);
});
