#!/usr/bin/env node
import { readProtectedJson, parseControllerConfig } from "./inspection.mjs";
import { inspectHost, renderReport } from "./controller.mjs";
import { verifyProtectedCiEvidence } from "./verify-ci-evidence.mjs";

const [command, option, ...rest] = process.argv.slice(2);
const json = option === "--json";
if (!["status", "preflight", "diagnose"].includes(command) || rest.length || (option && !json)) {
  console.error("Usage: vuln status|preflight|diagnose [--json]");
  process.exitCode = 2;
} else {
  let report;
  try {
    if (process.platform !== "linux") throw new Error("HOST_UNSUPPORTED");
    const config = parseControllerConfig(await readProtectedJson("/etc/vuln/controller.json"));
    const state = config.stateFile ? await readProtectedJson(config.stateFile) : null;
    const pidRecord = config.pidFile ? await readProtectedJson(config.pidFile) : null;
    const resourcePolicy = config.resourcePolicyFile ? await readProtectedJson(config.resourcePolicyFile) : null;
    const evidence = command === "preflight" && config.evidenceProposalFile ?
      await verifyProtectedCiEvidence({ proposalFile: config.evidenceProposalFile,
        credentialFile: config.evidenceCredentialFile }) : null;
    report = await inspectHost(command, { config, state, pidRecord, resourcePolicy, evidence });
  } catch (error) {
    const code = ["HOST_UNSUPPORTED", "UNPROTECTED_FILE", "INVALID_CONFIG"].includes(error.message) ? error.message : "HOST_INSPECTION_FAILED";
    report = { command, ok: false, code, blockers: [] };
  }
  process.stdout.write(renderReport(report, { json, interactive: Boolean(process.stdout.isTTY) }));
  if (!report.ok) process.exitCode = 1;
}
