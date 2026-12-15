import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { checkTestInventory } from "../scripts/testing/test-inventory.mjs";

test("inventory refuses omitted, stale and duplicated entry points", () => {
  const tracked = ["tests/a.test.mjs", "tests/b-postgres.mjs"];
  const valid = { version: 1, unit: [tracked[0]], database: [tracked[1]], browser: [], standalone: [], support: [] };
  assert.deepEqual(checkTestInventory(valid, tracked), []);
  assert.deepEqual(checkTestInventory({ ...valid, database: [] }, tracked), ["UNCLASSIFIED:tests/b-postgres.mjs"]);
  assert.deepEqual(checkTestInventory({ ...valid, support: [tracked[0]] }, tracked),
    ["DUPLICATE_ENTRY:tests/a.test.mjs", "INVALID_ROLE:tests/a.test.mjs"]);
  assert.deepEqual(checkTestInventory({ ...valid, unit: [], support: [tracked[0]] }, tracked), ["INVALID_ROLE:tests/a.test.mjs"]);
  assert.deepEqual(checkTestInventory(valid, [tracked[0]]), ["STALE_ENTRY:tests/b-postgres.mjs"]);
});

test("every tracked test entry has an explicit inventory role", () => {
  const paths = execFileSync("git", ["ls-files", "tests", "scripts/audit"], { encoding: "utf8" }).trim().split(/\r?\n/)
    .filter(path => path.startsWith("tests/") || path.endsWith(".test.mjs"));
  const inventory = JSON.parse(readFileSync(new URL("../ops/test-inventory.json", import.meta.url), "utf8"));
  assert.deepEqual(checkTestInventory(inventory, paths), []);
});
