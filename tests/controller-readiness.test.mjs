import test from "node:test";
import assert from "node:assert/strict";
import { assessReadiness } from "../scripts/testing/controller-readiness.mjs";

test("only an explicitly persistent, reachable and unblocked store can be ready", () => {
  const health = { readReady: true, writeReady: true, persistence: { enabled: true, dbReachable: true, blocked: false } };
  assert.equal(assessReadiness(health).ready, true);
  for (const persistence of [
    { ...health.persistence, enabled: false },
    { ...health.persistence, dbReachable: false },
    { ...health.persistence, blocked: true },
    { enabled: true, dbReachable: true },
  ]) assert.equal(assessReadiness({ ...health, persistence }).ready, false);
});

test("missing or malformed fields and incomplete read/write status fail closed", () => {
  for (const input of [null, {}, { readReady: true, writeReady: "true" }, { readReady: false, writeReady: true, persistence: {} }])
    assert.equal(assessReadiness(input).ready, false);
});
