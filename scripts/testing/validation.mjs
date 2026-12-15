import { spawn } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { readFileSync } from "node:fs";

const inventory = JSON.parse(readFileSync(new URL("../../ops/test-inventory.json", import.meta.url), "utf8"));

const stages = Object.freeze([
  { id: "lint", commands: [["node_modules/eslint/bin/eslint.js", "."]] },
  { id: "types", commands: [["node_modules/typescript/bin/tsc", "--noEmit", "--incremental", "false", "--pretty", "false"]] },
  { id: "test-inventory", commands: [["--test", "tests/test-inventory.test.mjs"]] },
  { id: "unit", commands: [["--experimental-vm-modules", "--test", ...inventory.unit]] },
  { id: "docs", commands: [
    ["--test", "tests/documentation-links.test.mjs"],
    ["scripts/check-documentation.mjs", "README.md", "docs/index.md", "docs/controller-readonly.md", "docs/documentation-overhaul-plan.md", "docs/unified-deployment-plan.md", "docs/unified-controller-infrastructure-plan.md", "docs/readme-modernization-plan.md"],
  ] },
  { id: "controller", commands: [["--test", "tests/controller-readiness.test.mjs", "tests/host-inspection.test.mjs", "tests/controller-commands.test.mjs", "tests/pm2-inspection.test.mjs", "tests/resources.test.mjs", "tests/release-publication.test.mjs", "tests/validation-evidence.test.mjs", "tests/github-evidence.test.mjs", "tests/deployment-journal.test.mjs", "tests/deployment-lock.test.mjs", "tests/deployment-transaction.test.mjs", "tests/artifact-integrity.test.mjs", "tests/controller-bundle.test.mjs"]] },
  { id: "summary-worker", commands: [["node_modules/typescript/bin/tsc", "-p", "tsconfig.summary-worker.json"]] },
  { id: "reporting-worker", commands: [["node_modules/typescript/bin/tsc", "-p", "tsconfig.reporting-worker.json"]] },
]);

export function parseArguments(args) {
  if (args.length === 0) return { profile: "local" };
  if (args.length === 1 && args[0] === "--ci") return { profile: "ci" };
  if (args.length === 2 && args[0] === "--child") return { profile: "child", child: args[1] };
  throw new Error("Usage: validate [--ci | --child STAGE]");
}

function executeCommand(args) {
  return new Promise((done) => {
    const env = {};
    for (const key of ["PATH", "Path", "SystemRoot", "WINDIR", "TEMP", "TMP", "HOME", "USERPROFILE"]) {
      if (process.env[key]) env[key] = process.env[key];
    }
    env.VULN_DISABLE_SCHEDULER = "true";
    const child = spawn(process.execPath, args, { stdio: "inherit", env, shell: false });
    const timer = setTimeout(() => child.kill(), 15 * 60 * 1000);
    let completed = false;
    const finish = (exitCode) => {
      if (completed) return;
      completed = true;
      clearTimeout(timer);
      done({ exitCode });
    };
    child.once("error", () => finish(1));
    child.once("close", (code) => finish(code ?? 1));
  });
}

async function executeStage(stage) {
  for (const command of stage.commands) {
    const result = await executeCommand(command);
    if (result.exitCode !== 0) return result;
  }
  return { exitCode: 0 };
}

export async function runValidation({ profile, child, execute = executeStage }) {
  if (profile === "ci") {
    return { version: 1, profile, ok: false, fullCi: false, releaseEvidence: false,
      code: "FULL_CI_NOT_IMPLEMENTED", stages: [] };
  }
  if (profile !== "local" && profile !== "child") throw new Error("Unknown validation profile");
  const chosen = profile === "child" ? stages.filter((stage) => stage.id === child) : stages;
  if (!chosen.length) throw new Error("Unknown validation stage");
  const results = [];
  for (const stage of chosen) {
    const start = Date.now();
    let outcome;
    try { outcome = await execute(stage); }
    catch { outcome = { exitCode: 1 }; }
    const passed = outcome?.exitCode === 0;
    results.push({ id: stage.id, status: passed ? "PASS" : "FAIL", durationMs: Date.now() - start });
  }
  return { version: 1, profile, ok: results.every((row) => row.status === "PASS"),
    fullCi: false, releaseEvidence: false, stages: results };
}

async function main() {
  try {
    const result = await runValidation(parseArguments(process.argv.slice(2)));
    for (const row of result.stages) console.log(`[${row.status}] ${row.id} (${row.durationMs}ms)`);
    if (result.code) console.error(result.code);
    console.log("This profile does not produce deployment evidence.");
    if (!result.ok) process.exitCode = 1;
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
  }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) await main();
