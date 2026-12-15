import test from "node:test";
import assert from "node:assert/strict";
import { runValidation, parseArguments } from "../scripts/testing/validation.mjs";
import { readFileSync } from "node:fs";

test("unit stage executes every explicitly inventoried unit entry", async () => {
  const inventory = JSON.parse(readFileSync(new URL("../ops/test-inventory.json", import.meta.url), "utf8"));
  let command;
  await runValidation({ profile: "child", child: "unit", execute: async stage => {
    command = stage.commands[0];
    return { exitCode: 0 };
  } });
  assert.deepEqual(command, ["--experimental-vm-modules", "--test", ...inventory.unit]);
});

test("the local profile runs each registered check and never claims release evidence", async () => {
  const seen = [];
  const result = await runValidation({ profile: "local", execute: async (stage) => {
    seen.push(stage.id);
    return { exitCode: 0 };
  } });
  assert.deepEqual(seen, ["lint", "types", "test-inventory", "unit", "docs", "controller", "summary-worker", "reporting-worker"]);
  assert.equal(result.ok, true);
  assert.equal(result.releaseEvidence, false);
  assert.equal(result.fullCi, false);
});

test("a failing check prevents a successful report", async () => {
  const result = await runValidation({ profile: "local", execute: async (stage) =>
    ({ exitCode: stage.id === "lint" ? 1 : 0 }) });
  assert.equal(result.ok, false);
  assert.equal(result.stages.find((stage) => stage.id === "lint").status, "FAIL");
});

test("CI fails closed until the full mandatory coverage and evidence contract exist", async () => {
  let invoked = false;
  const result = await runValidation({ profile: "ci", execute: async () => {
    invoked = true;
    return { exitCode: 0 };
  } });
  assert.equal(invoked, false);
  assert.equal(result.ok, false);
  assert.equal(result.releaseEvidence, false);
  assert.equal(result.code, "FULL_CI_NOT_IMPLEMENTED");
});

test("an individual stage is explicitly partial and unknown stages are rejected", async () => {
  const result = await runValidation({ profile: "child", child: "docs", execute: async () => ({ exitCode: 0 }) });
  assert.equal(result.ok, true);
  assert.equal(result.releaseEvidence, false);
  assert.deepEqual(result.stages.map((stage) => stage.id), ["docs"]);
  await assert.rejects(runValidation({ profile: "child", child: "made-up" }), /Unknown validation stage/);
});

test("command line options accept only the documented fixed forms", () => {
  assert.deepEqual(parseArguments([]), { profile: "local" });
  assert.deepEqual(parseArguments(["--ci"]), { profile: "ci" });
  assert.deepEqual(parseArguments(["--child", "docs"]), { profile: "child", child: "docs" });
  assert.throws(() => parseArguments(["--ci", "--skip"]), /Usage/);
  assert.throws(() => parseArguments(["--child", "docs", "--yes"]), /Usage/);
});
