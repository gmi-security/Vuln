import { readFile } from "node:fs/promises";

export function verifyNodeTestReport(text, minimumTests = 1) {
  const summary = {};
  for (const key of ["tests", "pass", "fail", "skipped"]) {
    const matches = [...text.matchAll(new RegExp(`^# ${key} (\\d+)$`, "gm"))];
    if (matches.length !== 1) throw new Error("TEST_REPORT_INCOMPLETE");
    summary[key] = Number(matches[0][1]);
  }
  if (!Number.isSafeInteger(minimumTests) || minimumTests < 1 || summary.tests < minimumTests ||
      summary.fail !== 0 || summary.skipped !== 0 || summary.pass !== summary.tests)
    throw new Error("TEST_REPORT_INCOMPLETE");
  return summary;
}

if (process.argv[1]?.endsWith("verify-node-test-report.mjs")) {
  try {
    const summary = verifyNodeTestReport(await readFile(process.argv[2], "utf8"), Number(process.argv[3]));
    console.log(`Verified ${summary.tests} tests with zero failures and skips.`);
  } catch (error) { console.error(error.message); process.exitCode = 1; }
}
