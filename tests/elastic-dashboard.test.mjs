// Run with: node --experimental-vm-modules --test tests/elastic-dashboard.test.mjs
// Optional database integration: ELASTIC_TEST_DATABASE_URL must point to the
// disposable local database created for these tests, never a production DB.
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { SourceTextModule, SyntheticModule } from "node:vm";
import { randomBytes } from "node:crypto";
import { setTimeout as delay } from "node:timers/promises";
import test from "node:test";
import ts from "typescript";
import pg from "pg";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";

const modules = new Map();
const overrides = new Map();
async function load(path) {
  path = resolve(path);
  if (modules.has(path)) return modules.get(path);
  const source = await readFile(path, "utf8");
  if (modules.has(path)) return modules.get(path);
  const js = ts.transpileModule(source, { compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext, jsx: ts.JsxEmit.ReactJSX } }).outputText;
  const loadedVmModule = new SourceTextModule(js, { identifier: path });
  modules.set(path, loadedVmModule);
  await loadedVmModule.link(async (specifier) => {
    if (specifier === "@/components/CveText") return load("components/CveText.tsx");
    if (specifier === "@/lib/elastic-dashboard") return load("lib/elastic-dashboard.ts");
    if (overrides.has(specifier)) {
      const values = overrides.get(specifier);
      return new SyntheticModule(Object.keys(values), function () { for (const [key, value] of Object.entries(values)) this.setExport(key, value); });
    }
    if (specifier.startsWith("@/lib/")) return load(`${specifier.slice(2)}.ts`);
    if (specifier.startsWith(".")) return load(resolve(dirname(path), `${specifier}.ts`));
    const imported = await import(specifier);
    const values = specifier === "rrule" ? { ...imported.default,...imported } : imported;
    return new SyntheticModule(Object.keys(values), function () { for (const key of Object.keys(values)) this.setExport(key, values[key]); });
  });
  return loadedVmModule;
}
const contractModule = await load("lib/elastic-dashboard.ts");
await contractModule.evaluate();
const contract = contractModule.namespace;
const clientModule = await load("lib/elastic-query-client.ts");
await clientModule.evaluate();
const client = clientModule.namespace;
process.env.NEXTAUTH_SECRET = randomBytes(32).toString("hex");
const numeric = { columns: [{ name: "managed", type: "long" }, { name: "coverage_pct", type: "double" }], rows: [[120, 80]], truncated: false };

test("queries retain the original ES|QL and reject invalid definitions", async () => {
  const parsed = contract.parseDefinition(contract.DEFAULT_COVERAGE, "asset-coverage");
  assert.match(parsed.query, /FROM logs-crowdstrike\.discover_asset-\*/);
  assert.equal(parsed.query, (await readFile("n8n/elastic/asset-coverage.esql", "utf8")).replace(/\r\n/g, "\n").trim());
  assert.throws(() => contract.parseDefinition({ ...parsed, refreshMinutes: 0 }, parsed.id));
  assert.throws(() => contract.parseDefinition({ ...parsed, query: "x".repeat(16001) }, parsed.id));
  assert.throws(() => contract.parseDefinition({ ...parsed, title: "" }, parsed.id));
  assert.equal(contract.parseDefinition({ ...parsed, description: " Imported CVE counts. " }, parsed.id).description, "Imported CVE counts.");
  assert.throws(() => contract.parseDefinition({ ...parsed, description: "x".repeat(601) }, parsed.id));
});
test("result parsing supports numeric summaries, nulls, and bounded tables", () => {
  const summary = contract.parseQueryResult({ columns: numeric.columns, values: [[120, null]] });
  assert.equal(contract.canShowMetrics(summary), true);
  const table = contract.parseQueryResult({ columns: [{ name: "host", type: "keyword" }], values: Array.from({ length: 101 }, (_, i) => [`host-${i}`]) });
  assert.equal(table.rows.length, 100);
  assert.equal(table.truncated, true);
  assert.equal(contract.canShowMetrics(table), false);
  assert.throws(() => contract.parseQueryResult({ columns: numeric.columns, values: [[120, 80]], is_partial: true }));
  assert.throws(() => contract.parseQueryResult({ columns: numeric.columns, values: [[120, 80]] }, true));
  assert.throws(() => contract.parseQueryResult({ columns: numeric.columns, values: [[NaN, 80]] }));
});

test("chart definitions preserve mappings and validate real result shapes", () => {
  const result = { columns: [{ name: "tier", type: "keyword" }, { name: "findings", type: "long" }], rows: [["P1", 8], ["P2", 12], ["P3", null]], truncated: false };
  const chart = { category: "tier", value: "findings" };
  assert.deepEqual(contract.suggestChart(result), chart);
  for (const display of ["bar", "line", "doughnut"]) {
    const definition = contract.parseDefinition({ ...contract.DEFAULT_COVERAGE, display, chart }, "chart-test");
    assert.deepEqual(definition.chart, chart);
    contract.validateDisplayResult(result, definition);
    assert.equal(contract.chartData(result, definition).points[2].value, null, "Missing values must not become zero");
    assert.throws(() => contract.parseDefinition({ ...definition, chart: undefined }, "chart-test"));
    assert.throws(() => contract.chartData({ ...result, rows: [["P1", 8], ["P1", 2]] }, definition), /one row per category/);
    assert.throws(() => contract.chartData({ ...result, columns: [result.columns[0]] }, definition), /missing/);
  }
  const negative = { ...result, rows: [["P1", -8], ["P2", 0]] };
  contract.validateDisplayResult(negative, { display: "bar", chart });
  assert.throws(() => contract.validateDisplayResult(negative, { display: "doughnut", chart }), /non-negative/);
  assert.throws(() => contract.chartData({ ...result, rows: [[null, 8]] }, { display: "bar", chart }), /cannot be null/);
  assert.throws(() => contract.chartData({ ...result, rows: [["P1", "8"]] }, { display: "bar", chart }), /finite numbers/);
  assert.throws(() => contract.chartData(result, { display: "bar", chart: { category: "findings", value: "tier" } }), /must be numeric/);
  contract.validateDisplayResult({ ...result, rows: [] }, { display: "bar", chart });
  assert.equal(contract.parseDefinition(contract.DEFAULT_COVERAGE, "asset-coverage").chart, undefined);
});

test("line charts sort and retain real time coordinates and missing points", () => {
  const result = { columns: [{ name: "time", type: "date" }, { name: "count", type: "long" }],
    rows: [["2026-09-24T03:00:00Z", 8], ["2026-09-24T00:00:00Z", 2], ["2026-09-24T01:00:00Z", null]], truncated: false };
  const data = contract.chartData(result, { display: "line", chart: { category: "time", value: "count" } });
  assert.equal(data.scale, "time");
  assert.deepEqual(data.points.map((p) => p.value), [2, null, 8]);
  assert.equal(data.points[2].x - data.points[1].x, 7200000);
});

test("native charts render valid SVG, accessible data, and explicit empty states", async () => {
  const loadedVmModule = await load("components/ElasticResultChart.tsx");
  await loadedVmModule.evaluate();
  const chart = { category: "tier", value: "count" };
  const base = { columns: [{ name: "tier", type: "keyword" }, { name: "count", type: "long" }], rows: [["P1", 8], ["P2", 12]], truncated: false };
  const render = (display, result = base) => renderToStaticMarkup(createElement(loadedVmModule.namespace.default, { result, definition: { display, chart } }));
  for (const display of ["bar", "line", "doughnut"]) {
    const html = render(display);
    assert.match(html, /<svg/);
    assert.match(html, /View chart data/);
    assert.match(html, /role="img"/);
    assert.doesNotMatch(html, /NaN|Infinity/);
    assert.match(render(display, { ...base, rows: [] }), /returned no rows/);
    assert.match(render(display, { ...base, rows: [["P1", null]] }), /No numeric values/);
    assert.match(render(display, { ...base, truncated: true }), /Partial chart/);
    assert.doesNotMatch(render(display, { ...base, rows: [["P1", 8]] }), /NaN|Infinity/);
  }
  assert.match(render("doughnut", { ...base, rows: [["P1", 0]] }), /All values are zero/);
  assert.match(render("doughnut", { ...base, rows: [["P1", -2]] }), /non-negative/);
  assert.doesNotMatch(render("bar", { ...base, rows: [["P1", -2], ["P2", 0], ["P3", 8]] }), /NaN|Infinity/);
  const gaps = render("line", { ...base, rows: [["P1", 2], ["P2", null], ["P3", 8]] });
  assert.match(gaps, /d="M[^"]* M/);
  const severityChart = renderToStaticMarkup(createElement(loadedVmModule.namespace.default, {
    result: { columns: [{ name: "severity", type: "keyword" }, { name: "unique_cves", type: "long" }], rows: [["Critical", 3], ["High", 5], ["Medium", 2], ["Low", 1], ["None", 0], ["Unknown", 0]], truncated: false },
    definition: { display: "doughnut", chart: { category: "severity", value: "unique_cves" } },
  }));
  assert.match(severityChart, /Unique CVEs/);
  for (const color of ["#b30e14", "#f97316", "#f5a623", "#4aa3ff"]) assert.ok(severityChart.includes(color));
  assert.doesNotMatch(severityChart, /NaN|Infinity/);
});
test("only public HTTPS endpoints are supported; internal addresses are blocked", () => {
  for (const endpoint of ["http://example.com", "https://user:key@example.com", "https://localhost", "https://example.com?key=x", "https://deployment.kb.region.aws.found.io"]) {
    assert.throws(() => client.normalizeEndpoint(endpoint));
  }
  for (const ip of ["127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.100.100.200", "0.0.0.0", "224.0.0.1"]) assert.equal(client.isPublicIPv4(ip), false);
  assert.equal(client.isPublicIPv4("8.8.8.8"), true);
});
test("saved API keys are authenticated-encrypted, with tamper detection", () => {
  const connection = { endpoint: "https://elastic.example.com", apiKey: "private-test-key" };
  const sealed = client.sealConnection(connection);
  assert.equal(sealed.includes(connection.apiKey), false);
  assert.deepEqual(client.openConnection(sealed), connection);
  const parts = sealed.split(".");
  parts[3] = Buffer.from("tampered").toString("base64");
  assert.throws(() => client.openConnection(parts.join(".")));
});

test("HTTP client rejects metadata and loopback endpoints before sending a key", async () => {
  for (const endpoint of ["https://127.0.0.1", "https://169.254.169.254"]) {
    await assert.rejects(() => client.executeEsql({ endpoint, apiKey: "never-sent-test-key" }, "ROW x = 1"), /public Elasticsearch/);
  }
});

test("async queries wait for completion, reject partial data, and clean up owned queries", async () => {
  const calls = [];
  let replies = [];
  overrides.set("./customer-elastic-query", {checkReviewedElasticConnection:async()=>{}, executeCustomerEsql:async(_connection,_query,_background,datasets)=>{lastElasticDatasets=datasets;return fakeQuery();}});
  overrides.set("./elastic-query-client", { elasticJsonRequest: async (_connection, path, method, body) => {
    calls.push({ path, method, body });
    if (method === "DELETE") return { body: { acknowledged: true }, warning: false };
    const reply = replies.shift();
    if (reply instanceof Error) throw reply;
    assert.ok(reply, "Unexpected Elastic request");
    return { body: reply, warning: false };
  } });
  const loadedVmModule = await load("lib/elastic-async-client.ts");
  await loadedVmModule.evaluate();
  const execute = (budget) => loadedVmModule.namespace.executeEsqlAsync({ endpoint: "https://elastic.example.com", apiKey: "never-sent" }, "ROW x = 1", budget);
  const complete = { columns: numeric.columns, values: numeric.rows, is_running: false };
  replies = [complete];
  assert.deepEqual(await execute(), numeric);
  assert.match(calls[0].path, /_query\/async/);
  assert.equal(calls[0].body.wait_for_completion_timeout, "1s");
  assert.equal(calls[0].body.keep_alive, "10m");
  replies = [{ id: "job/id", is_running: true, is_partial: true }, complete];
  assert.deepEqual(await execute(), numeric);
  assert.ok(calls.some((call) => call.method === "GET" && call.path.includes("job%2Fid")));
  assert.equal(calls.at(-1).method, "DELETE");
  replies = [{ ...complete, id: "partial", is_partial: true }];
  await assert.rejects(execute, /incomplete results/);
  assert.equal(calls.at(-1).method, "DELETE");
  replies = [{ id: "timeout", is_running: true }];
  await assert.rejects(() => execute(0), /five-minute/);
  assert.equal(calls.at(-1).method, "DELETE");
  replies = [{ is_running: true }];
  await assert.rejects(execute, /query ID/);
  overrides.delete("./elastic-query-client");
});

test("Elastic validation details exclude API keys and authorization tokens", () => {
  const error = client.elasticFailure(400, { error: { reason: "Unknown column [bad_field]. secret-key ApiKey another-secret\nline 2" } }, "secret-key");
  assert.match(error.message, /bad_field/);
  assert.doesNotMatch(error.message, /secret-key|another-secret|\n/);
  assert.doesNotMatch(client.elasticFailure(403, { error: { reason: "sensitive" } }, "key").message, /sensitive/);
});

test("elasticFailure keeps error.type alongside error.reason -- callers like ensureScannerIndex match on the exception name, not just the sentence", () => {
  const error = client.elasticFailure(400, {
    error: { type: "resource_already_exists_exception", reason: "index [gmi-nessus-findings/cmgzkoQ] already exists" },
  }, "key");
  assert.match(error.message, /resource_already_exists_exception/);
  assert.match(error.message, /already exists/);
});

test("Postgres integration: persistence, source isolation, stale-result retention and edit races", { skip: !process.env.ELASTIC_TEST_DATABASE_URL }, async () => {
  const url = new URL(process.env.ELASTIC_TEST_DATABASE_URL);
  assert.ok(["127.0.0.1", "localhost"].includes(url.hostname) && url.pathname === "/elastic_test", "Use the disposable local elastic_test database.");
  process.env.ELASTIC_VULN_DATABASE_URL = url.toString();
  const db = new pg.Pool({ connectionString: url.toString() });
  let response = numeric;
  let fail = false;
  let hold = null;
  overrides.set("./dashboard-customer", {validateDashboardCustomer:async id=>{
    if (!["CO-A","CO-B"].includes(id)) throw new contract.DashboardError("Customer not found.",404);
  }});
  overrides.set("./persist", { applicationDatabase: () => null });
  overrides.set("./store", {getCompany:id=>["CO-A","CO-B","CO-1"].includes(id)?{id,name:id}:undefined});
  let reviewedRoutes = null, elasticRoutes = null;
  const routeModule = await load("lib/customer-query-routing-server.ts"); await routeModule.evaluate();
  const selectRoute = routeModule.namespace.selectQueryRoute;
  overrides.set("./customer-query-routing-server", {
    loadReviewedQueryRoutes: async(_db,source="crowdstrike")=>source==="elastic"?elasticRoutes:reviewedRoutes, selectQueryRoute:selectRoute,
    recheckQueryRoute:async(_db,route)=>{if(route && !(route.provider==="elastic"?elasticRoutes:reviewedRoutes)?.some(r=>r.bindingKey===route.bindingKey))throw new contract.DashboardError("Customer query approval changed.",409);}
  });
  overrides.set("./elastic-vuln-server", { elasticVulnEnabled: () => true });
  let lastElasticDatasets;
  const fakeQuery = async () => {
      if (hold) { const wait = hold; hold = null; return await wait; }
      if (fail) throw new contract.DashboardError("Simulated Elastic outage.");
      return response;
  };
  overrides.set("./customer-elastic-query", {checkReviewedElasticConnection:async()=>{}, executeCustomerEsql:async(_connection,_query,_background,datasets)=>{lastElasticDatasets=datasets;return fakeQuery();}});
  overrides.set("./elastic-query-client", { ...client, executeEsql: fakeQuery });
  overrides.set("./elastic-async-client", { executeEsqlAsync: fakeQuery });
  const falconModule = await load("lib/crowdstrike-dashboard-client.ts");
  await falconModule.evaluate();
  let falconFail = false, falconHold = null;
  const falconResult = { columns: [{ name: "findings", type: "long" }], rows: [[7]], truncated: false };
  let patchHold = null, lastPatchInput, lastQueryCid;
  const patchPacket = { cve: "CVE-2026-12345", hostCount: 104, findingCount: 108, body: "All hosts and remediations", csv: "test csv",
    tenantIds: ["test-tenant"], hostScope: ["test-tenant:host-1"], collectedAt: new Date().toISOString(), worstSeverity: "Critical" };
  // This suite exercises dashboard jobs, not ticket persistence or live CW operations.
  overrides.set("./patch-ticket-store", {
    activeTicketedPairs: async () => new Set(), persistPreparedPatch: async id => id,
    verifyPatchTicketFix: async () => { throw new Error("Unexpected ticket verification"); },
  });
  overrides.set("./patch-group-ticket-store", {
    persistPreparedGroups: async () => { throw new Error("Unexpected consolidation"); },
    verifyGroupTicketFix: async () => { throw new Error("Unexpected group verification"); },
  });
  overrides.set("./crowdstrike-dashboard-client", { ...falconModule.namespace, executePatchRequest: async (_connection,input) => {
    lastPatchInput=input;
    if (patchHold) { const wait = patchHold; patchHold = null; return wait; }
    return structuredClone(patchPacket);
  }, testCrowdStrikeConnection: async () => {}, executeCrowdStrike: async (_connection,_input,_budget,cid) => {
    lastQueryCid=cid;
    if (falconHold) { const wait = falconHold; falconHold = null; return wait; }
    if (falconFail) throw new contract.DashboardError("Simulated CrowdStrike outage.");
    return falconResult;
  } });
  const storeModule = await load("lib/elastic-dashboard-store.ts");
  await storeModule.evaluate();
  const store = storeModule.namespace;
  async function waitFor(check) {
    for (let n = 0; n < 100; n++) { if (await check()) return; await delay(25); }
    assert.fail("Timed out waiting for refresh.");
  }
  try {
    await db.query("DROP TABLE IF EXISTS dashboard_daily_history, dashboard_source_connections, elastic_dashboard_jobs, elastic_dashboard_audit, elastic_dashboard_queries, elastic_dashboard_connection");
    await db.query("CREATE TABLE IF NOT EXISTS vuln_store (key TEXT PRIMARY KEY, data JSONB); INSERT INTO vuln_store VALUES ('sentinel', '{\"keep\":true}') ON CONFLICT DO NOTHING");
    const first = await store.readDashboard(true);
    assert.equal(first.storageReady, true);
    assert.equal(first.connected, false);
    assert.equal(first.queries.length, 1);
    assert.ok(!first.queries.some(q => q.id === "crowdstrike-daily-open-vulnerabilities"), "Do not install the daily tile before CrowdStrike is connected");
    await store.saveConnection({ endpoint: "https://elastic.example.com", apiKey: "private-test-key" }, "admin-connect");
    await waitFor(async () => (await store.readDashboard(true)).queries[0].result !== null);
    const raw = (await db.query("SELECT secret FROM elastic_dashboard_connection")).rows[0].secret;
    assert.equal(raw.includes("private-test-key"), false);
    const memberView = await store.readDashboard(false);
    assert.equal(memberView.endpoint, undefined);
    assert.equal(JSON.stringify(memberView).includes("private-test-key"), false);
    await assert.rejects(() => store.saveConnection({ endpoint: "https://other.example.com", apiKey: "" }, "admin-other"));
    await store.saveQuery({ ...contract.DEFAULT_COVERAGE, id: "extra", title: "Extra query" }, "admin-extra");
    assert.equal((await store.readDashboard(true)).queries.length, 2);
    // A customer refresh must not run another customer's overdue tile.
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = '2000-01-01', attempted_at = '2000-01-01'");
    store.triggerRefresh(true,["extra"]);
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const scopedAttempts = (await db.query("SELECT id, attempted_at FROM elastic_dashboard_queries ORDER BY id")).rows;
    assert.equal(scopedAttempts.find(row=>row.id === "asset-coverage").attempted_at.toISOString(),"2000-01-01T00:00:00.000Z");
    assert.ok(scopedAttempts.find(row=>row.id === "extra").attempted_at.getUTCFullYear() > 2000);
    store.triggerRefresh(true,[]);
    assert.ok(!globalThis.__elasticDashboard.ticking,"empty customer scope cannot fall back to a global refresh");
    await db.query("UPDATE elastic_dashboard_queries SET definition=jsonb_set(definition,'{companyId}','\"CO-A\"'),next_attempt='2000-01-01',attempted_at='2000-01-01' WHERE id='extra'");
    store.triggerRefresh(true,["extra"],"CO-B");
    await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.equal((await db.query("SELECT attempted_at FROM elastic_dashboard_queries WHERE id='extra'")).rows[0].attempted_at.getUTCFullYear(),2000);
    await assert.rejects(()=>store.requestCustomerQueryRefresh("CO-B","extra","member"));
    // With the scheduler paused, a manual request must survive busy previews.
    globalThis.__elasticDashboard.running=2;
    await store.requestCustomerQueryRefresh("CO-A","extra","member");
    await store.requestCustomerQueryRefresh("CO-A","extra","member"); // wakes the same queued request
    await delay(100);
    assert.equal((await db.query("SELECT attempted_at FROM elastic_dashboard_queries WHERE id='extra'")).rows[0].attempted_at.getUTCFullYear(),2000);
    globalThis.__elasticDashboard.running=0;
    await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.ok((await db.query("SELECT attempted_at FROM elastic_dashboard_queries WHERE id='extra'")).rows[0].attempted_at.getUTCFullYear()>2000,'queued refresh must run after capacity returns without the scheduler');
    // A second dispatch after a long refresh must not consume the same request
    // again merely because the thirty-second retry throttle has elapsed.
    await db.query("UPDATE elastic_dashboard_queries SET attempted_at='2000-01-01' WHERE id='extra'");
    store.triggerRefresh(true,["extra"],"CO-A");await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.equal((await db.query("SELECT attempted_at FROM elastic_dashboard_queries WHERE id='extra'")).rows[0].attempted_at.getUTCFullYear(),2000);
    await db.query("UPDATE elastic_dashboard_queries SET definition=definition-'companyId' WHERE id='extra'");
    const old = (await store.readDashboard(true)).queries.find((q) => q.id === "extra");
    fail = true;
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour', attempted_at = now() - interval '1 hour'");
    store.triggerRefresh();
    await waitFor(async () => (await store.readDashboard(true)).queries.every((q) => q.error));
    const failed = (await store.readDashboard(true)).queries.find((q) => q.id === "extra");
    assert.deepEqual(failed.result, old.result);
    assert.equal(failed.refreshedAt, old.refreshedAt);
    fail = false;
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    let release;
    hold = new Promise((resolve) => { release = resolve; });
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour' WHERE id = 'extra'");
    store.triggerRefresh();
    await waitFor(() => hold === null);
    response = { ...numeric, rows: [[999, 90]] };
    await store.saveQuery({ ...contract.DEFAULT_COVERAGE, id: "extra", title: "Edited query" }, "admin-edit");
    release(numeric);
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const edited = (await store.readDashboard(true)).queries.find((q) => q.id === "extra");
    assert.equal(edited.result.rows[0][0], 999, "Old in-flight results cannot overwrite an edit.");
    const chartResult = { columns: [{ name: "tier", type: "keyword" }, { name: "findings", type: "long" }], rows: [["P1", 8], ["P2", 12]], truncated: false };
    response = chartResult;
    const chartDefinition = { ...contract.DEFAULT_COVERAGE, id: "priority-chart", display: "bar", chart: { category: "tier", value: "findings" } };
    await store.saveQuery(chartDefinition, "chart-member");
    assert.deepEqual((await store.readDashboard(true)).queries.find((q) => q.id === "priority-chart").chart, chartDefinition.chart);
    response = numeric;
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour' WHERE id = 'priority-chart'");
    store.triggerRefresh();
    await waitFor(async () => Boolean((await store.readDashboard(true)).queries.find((q) => q.id === "priority-chart").error));
    const retainedChart = (await store.readDashboard(true)).queries.find((q) => q.id === "priority-chart");
    assert.deepEqual(retainedChart.result, chartResult, "A changed result schema must retain the last valid chart");
    assert.match(retainedChart.error, /missing/);
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.deepEqual((await db.query("SELECT data FROM vuln_store WHERE key = 'sentinel'")).rows[0].data, { keep: true });
    const jobsModule = await load("lib/elastic-dashboard-jobs.ts");
    await jobsModule.evaluate();
    const jobs = jobsModule.namespace;
    response = numeric;
    const previewJob = await jobs.enqueueDashboardJob("preview", { query: "ROW x = 1" }, "member-preview");
    assert.equal(previewJob.status, "queued");
    await waitFor(async () => (await jobs.readDashboardJob(previewJob.jobId, "member-preview")).status === "succeeded");
    assert.deepEqual((await jobs.readDashboardJob(previewJob.jobId, "member-preview")).result, numeric);
    await assert.rejects(() => jobs.readDashboardJob(previewJob.jobId, "different-member"), /not found/);
    const saveJob = await jobs.enqueueDashboardJob("save", { ...contract.DEFAULT_COVERAGE, id: "queued-save" }, "member-save");
    await waitFor(async () => (await jobs.readDashboardJob(saveJob.jobId, "member-save")).status === "succeeded");
    assert.equal((await jobs.readDashboardJob(saveJob.jobId, "member-save")).saved, true);
    assert.ok((await store.readDashboard(true)).queries.some((q) => q.id === "queued-save"));
    await waitFor(() => !globalThis.__elasticJobs.working);
    let finishJob;
    hold = new Promise((resolve) => { finishJob = resolve; });
    const conflictJob = await jobs.enqueueDashboardJob("save", { ...contract.DEFAULT_COVERAGE, id: "queued-save", title: "Outdated title" }, "member-conflict");
    await waitFor(() => hold === null);
    await store.saveQuery({ ...contract.DEFAULT_COVERAGE, id: "queued-save", title: "Newer edit" }, "newer-edit");
    finishJob(numeric);
    await waitFor(async () => (await jobs.readDashboardJob(conflictJob.jobId, "member-conflict")).status === "failed");
    assert.equal((await store.readDashboard(true)).queries.find((q) => q.id === "queued-save").title, "Newer edit");
    await waitFor(() => !globalThis.__elasticJobs.working);
    await db.query("INSERT INTO elastic_dashboard_jobs (id, actor, kind, input, connection_revision, status, started_at) VALUES ('00000000-0000-0000-0000-000000000001', 'interrupted', 'preview', '{}', 1, 'running', now() - interval '13 minutes')");
    jobs.triggerDashboardJobs();
    await waitFor(async () => (await db.query("SELECT status FROM elastic_dashboard_jobs WHERE actor = 'interrupted'")).rows[0].status === "failed");
    await waitFor(() => !globalThis.__elasticJobs.working);
    const falconConnection = { region: "us-2", clientId: "fake-falcon-id", clientSecret: "fake-falcon-secret" };
    const elasticBefore = (await store.readDashboard(true)).queries.find((q) => q.id === "extra");
    await store.saveCrowdStrikeConnection(falconConnection, "falcon-connect");
    assert.deepEqual((await store.readDashboard(true)).queries.find((q) => q.id === "extra").result, elasticBefore.result);
    const publicView = await store.readDashboard(true);
    assert.equal(publicView.crowdstrike.connected, true);
    assert.equal(publicView.crowdstrike.region, "us-2");
    assert.doesNotMatch(JSON.stringify(publicView), /fake-falcon/);
    const sealedFalcon = (await db.query("SELECT secret FROM dashboard_source_connections")).rows[0].secret;
    assert.ok(!sealedFalcon.includes("fake-falcon"));
    const beforePatch = (await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_queries")).rows[0].count;
    const patchJob = await jobs.enqueueDashboardJob("patch", { cve: patchPacket.cve }, "patch-member");
    await waitFor(async () => (await jobs.readDashboardJob(patchJob.jobId, "patch-member")).status === "succeeded");
    assert.deepEqual((await jobs.readDashboardJob(patchJob.jobId, "patch-member")).patchRequest, patchPacket);
    await assert.rejects(() => jobs.readDashboardJob(patchJob.jobId, "other-member"), /not found/);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_queries")).rows[0].count, beforePatch, "Preparing a patch request never adds or edits tiles");
    await db.query("UPDATE elastic_dashboard_jobs SET expires_at = now() - interval '1 minute' WHERE id = $1", [patchJob.jobId]);
    await assert.rejects(() => jobs.readDashboardJob(patchJob.jobId, "patch-member"), /expired|not found/);
    const falconDefinition = { id: "falcon-history", title: "Open findings", query: "status:['open','reopen']", source: "crowdstrike",
      crowdstrike: { ...contract.DEFAULT_CROWDSTRIKE, history: true }, display: "line", chart: { category: "day", value: "findings" }, refreshMinutes: 1440, enabled: true };
    const falconPreview = await jobs.enqueueDashboardJob("preview", falconDefinition, "falcon-preview");
    await waitFor(async () => (await jobs.readDashboardJob(falconPreview.jobId, "falcon-preview")).status === "succeeded");
    assert.equal((await jobs.readDashboardJob(falconPreview.jobId, "falcon-preview")).result.rows[0][1], 7);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history")).rows[0].count, 0, "Preview never saves history");
    const falconSave = await jobs.enqueueDashboardJob("save", falconDefinition, "falcon-save");
    await waitFor(async () => (await jobs.readDashboardJob(falconSave.jobId, "falcon-save")).status === "succeeded");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history")).rows[0].count, 1);
    const signature = store.historySignature(falconDefinition);
    await db.query(`INSERT INTO dashboard_daily_history (query_id, connection_revision, signature, day, value)
      VALUES ('falcon-history', 1, $1, (now() AT TIME ZONE 'UTC')::date - 2, 10)`, [signature]);
    await store.saveQuery(falconDefinition, "falcon-resave");
    const trend = (await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id);
    assert.deepEqual(trend.result.rows.map((row) => row[1]), [10, null, 7], "Missing days are gaps and same-day saves upsert");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history")).rows[0].count, 2);
    falconFail = true;
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour' WHERE id = 'falcon-history'");
    store.triggerRefresh();
    await waitFor(async () => Boolean((await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id).error));
    assert.deepEqual((await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id).result, trend.result);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history")).rows[0].count, 2);
    falconFail = false;
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    await store.saveQuery({ ...falconDefinition, query: "status:'open'" }, "falcon-changed-filter");
    assert.equal((await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id).result.rows.length, 1, "Changed filters do not mix past populations");
    // Replacing Elastic cannot invalidate CrowdStrike results or private jobs.
    await store.saveConnection({ endpoint: "https://replacement.example.com", apiKey: "replacement-test-key" }, "elastic-replacement");
    assert.equal((await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id).result.rows[0][1], 7);
    assert.equal((await jobs.readDashboardJob(falconPreview.jobId, "falcon-preview")).status, "succeeded");
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    let releaseFalcon;
    falconHold = new Promise((resolve) => { releaseFalcon = resolve; });
    const staleFalcon = await jobs.enqueueDashboardJob("save", { ...falconDefinition, title: "Stale connection" }, "falcon-stale");
    await waitFor(() => falconHold === null);
    await store.saveCrowdStrikeConnection({ ...falconConnection, region: "us-1" }, "falcon-replacement");
    releaseFalcon(falconResult);
    await waitFor(() => !globalThis.__elasticJobs.working);
    await assert.rejects(() => jobs.readDashboardJob(staleFalcon.jobId, "falcon-stale"), /connection changed/);
    assert.notEqual((await store.readDashboard(true)).queries.find((q) => q.id === falconDefinition.id).title, "Stale connection");
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const recoverSecret = (await db.query("SELECT secret FROM dashboard_source_connections WHERE source = 'crowdstrike'")).rows[0].secret;
    await db.query("UPDATE dashboard_source_connections SET secret = 'unreadable' WHERE source = 'crowdstrike'");
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '2 hours' WHERE id = 'falcon-history'");
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour' WHERE id = 'extra'");
    response = { ...numeric, rows: [[321, 80]] };
    store.triggerRefresh();
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const recoveredView = await store.readDashboard(true);
    assert.match(recoveredView.queries.find((q) => q.id === falconDefinition.id).error, /cannot be opened/);
    assert.equal(recoveredView.queries.find((q) => q.id === "extra").result.rows[0][0], 321, "A broken source must not block other source refreshes");
    await db.query("UPDATE dashboard_source_connections SET secret = $1 WHERE source = 'crowdstrike'", [recoverSecret]);
    // Adding a tile persists immediately, even while the remote request is held.
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() + interval '1 day'");
    const jobCount = (await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_jobs")).rows[0].count;
    let finishInitial;
    hold = new Promise((resolve) => { finishInitial = resolve; });
    const immediateDefinition = { ...contract.DEFAULT_COVERAGE, id: "immediate", title: "Immediate tile", enabled: false };
    try {
      const saved = await Promise.race([
        store.addDashboardTile(immediateDefinition, "immediate-save"),
        delay(2000).then(() => { throw new Error("Saving waited for remote execution."); }),
      ]);
      assert.equal(saved.saved, true);
      assert.equal(saved.query.id, "immediate");
      assert.equal(saved.query.result, null);
      assert.ok((await store.readDashboard(true)).queries.some((q) => q.id === "immediate"));
      assert.equal((await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_jobs")).rows[0].count, jobCount, "Adding does not enqueue a save job");
      await waitFor(() => hold === null);
    } finally { finishInitial(numeric); }
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const firstImmediate = (await store.readDashboard(true)).queries.find((q) => q.id === "immediate");
    assert.deepEqual(firstImmediate.result, numeric, "Auto-refresh off still gets an initial result");
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() - interval '1 hour' WHERE id = 'immediate'");
    response = { ...numeric, rows: [[777, 95]] };
    store.triggerRefresh();
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.deepEqual((await store.readDashboard(true)).queries.find((q) => q.id === "immediate").result, numeric, "Paused tiles do not refresh automatically after the initial load");

    // Capacity delays execution, never saving and never a false tile error.
    globalThis.__elasticDashboard.running = 2;
    try {
      await store.addDashboardTile({ ...immediateDefinition, title: "Renamed immediately" }, "rename-tile");
      await waitFor(() => !globalThis.__elasticDashboard.ticking);
      const pending = (await db.query("SELECT result, last_error, refresh_requested FROM elastic_dashboard_queries WHERE id = 'immediate'")).rows[0];
      assert.deepEqual(pending.result, numeric, "Cosmetic edits keep the last good result");
      assert.equal(pending.last_error, null);
      assert.equal(pending.refresh_requested, true);
    } finally { globalThis.__elasticDashboard.running = 0; }
    store.triggerRefresh();
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.equal((await store.readDashboard(true)).queries.find((q) => q.id === "immediate").result.rows[0][0], 777);

    // An edited definition cannot be overwritten by its previous in-flight run.
    let finishOld;
    hold = new Promise((resolve) => { finishOld = resolve; });
    try {
      await store.addDashboardTile({ ...immediateDefinition, query: "ROW count = 1" }, "old-definition");
      await waitFor(() => hold === null);
      const updated = await store.addDashboardTile({ ...immediateDefinition, query: "ROW count = 2" }, "new-definition");
      assert.equal(updated.query.result, null, "A changed query clears the old population");
    } finally { finishOld(numeric); }
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.equal((await store.readDashboard(true)).queries.find((q) => q.id === "immediate").result, null, "Stale execution cannot overwrite the edit");
    fail = true;
    store.triggerRefresh();
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const failedTile = (await store.readDashboard(true)).queries.find((q) => q.id === "immediate");
    assert.equal(failedTile.query, "ROW count = 2");
    assert.match(failedTile.error, /Simulated Elastic outage/, "Remote failure appears on the saved tile");
    fail = false;

    // CrowdStrike history begins on the background collection, not the save.
    let finishNewFalcon;
    falconHold = new Promise((resolve) => { finishNewFalcon = resolve; });
    try {
      const immediateFalcon = await store.addDashboardTile({ ...falconDefinition, id: "immediate-falcon" }, "immediate-falcon");
      assert.equal(immediateFalcon.query.result, null);
      assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history WHERE query_id = 'immediate-falcon'")).rows[0].count, 0);
      await waitFor(() => falconHold === null);
    } finally { finishNewFalcon(falconResult); }
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history WHERE query_id = 'immediate-falcon'")).rows[0].count, 1);
    // Layout writes preserve cached data and query revisions, and reject stale lists.
    const beforeOrder = (await store.readDashboard(true)).queries;
    const reversedIds = beforeOrder.map((q) => q.id).reverse();
    const beforeRevisions = (await db.query("SELECT id, revision FROM elastic_dashboard_queries ORDER BY id")).rows;
    await store.reorderDashboardTiles({ ids: reversedIds }, "layout-member");
    assert.deepEqual((await store.readDashboard(true)).queries.map((q) => q.id), reversedIds);
    assert.deepEqual((await db.query("SELECT id, revision FROM elastic_dashboard_queries ORDER BY id")).rows, beforeRevisions, "Reordering must not invalidate active query work");
    const cachedBeforeOrder = beforeOrder.find((q) => q.id === "extra").result;
    assert.deepEqual((await store.readDashboard(true)).queries.find((q) => q.id === "extra").result, cachedBeforeOrder);
    for (const ids of [[reversedIds[0], reversedIds[0]], ["bad/id"], Array(25).fill("a")]) {
      await assert.rejects(() => store.reorderDashboardTiles({ ids }, "invalid-order"));
    }
    await assert.rejects(() => store.reorderDashboardTiles({ ids: reversedIds.slice(1) }, "stale-order"), /tiles changed/);
    assert.deepEqual((await store.readDashboard(true)).queries.map((q) => q.id), reversedIds, "Invalid order is atomic");
    globalThis.__elasticDashboard.running = 2;
    try {
      await store.addDashboardTile({ ...immediateDefinition, id: "new-after-order" }, "add-after-layout");
      await waitFor(() => !globalThis.__elasticDashboard.ticking);
      assert.equal((await store.readDashboard(true)).queries.at(-1).id, "new-after-order", "New tiles append after the saved layout");
      await store.addDashboardTile({ ...immediateDefinition, title: "Edited without moving" }, "edit-after-layout");
      await waitFor(() => !globalThis.__elasticDashboard.ticking);
      assert.deepEqual((await store.readDashboard(true)).queries.slice(0, -1).map((q) => q.id), reversedIds);
      await store.deleteDashboardTile("new-after-order", "cleanup-order-test");
    } finally { globalThis.__elasticDashboard.running = 0; }
    // Deletion must win against both automatic refresh and legacy queued saves.
    let finishDeletedRefresh;
    hold = new Promise((resolve) => { finishDeletedRefresh = resolve; });
    try {
      await store.addDashboardTile(immediateDefinition, "refresh-before-delete");
      await waitFor(() => hold === null);
      await store.deleteDashboardTile("immediate", "delete-member");
      await store.deleteDashboardTile("immediate", "delete-member");
      await assert.rejects(() => store.reorderDashboardTiles({ ids: reversedIds }, "deleted-order"), /tiles changed/);
      assert.ok(!(await store.readDashboard(true)).queries.some((q) => q.id === "immediate"));
      await assert.rejects(() => store.addDashboardTile(immediateDefinition, "stale-form"), /deleted/);
    } finally { finishDeletedRefresh(numeric); }
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    assert.equal((await db.query("SELECT result FROM elastic_dashboard_queries WHERE id = 'immediate'")).rows[0].result, null);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_audit WHERE query_id = 'immediate' AND action = 'query.deleted'")).rows[0].count, 1);
    let finishDeletedSave;
    falconHold = new Promise((resolve) => { finishDeletedSave = resolve; });
    try {
      const deletedJob = await jobs.enqueueDashboardJob("save", { ...falconDefinition, id: "immediate-falcon" }, "save-before-delete");
      await waitFor(() => falconHold === null);
      await store.deleteDashboardTile("immediate-falcon", "delete-member");
      assert.equal((await jobs.readDashboardJob(deletedJob.jobId, "save-before-delete")).status, "failed");
    } finally { finishDeletedSave(falconResult); }
    await waitFor(() => !globalThis.__elasticJobs.working);
    assert.ok(!(await store.readDashboard(true)).queries.some((q) => q.id === "immediate-falcon"));
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history WHERE query_id = 'immediate-falcon'")).rows[0].count, 0);
    await store.deleteDashboardTile("asset-coverage", "delete-default");
    await db.query("INSERT INTO elastic_dashboard_queries (id, definition) VALUES ($1, $2::jsonb) ON CONFLICT (id) DO NOTHING", [contract.DEFAULT_COVERAGE.id, JSON.stringify(contract.DEFAULT_COVERAGE)]);
    assert.ok(!(await store.readDashboard(true)).queries.some((q) => q.id === "asset-coverage"), "Startup seeding must not recreate a deleted default tile");
    assert.deepEqual((await db.query("SELECT data FROM vuln_store WHERE key = 'sentinel'")).rows[0].data, { keep: true });
    // Let the next isolated HTTP smoke process seed its default tile.
    await db.query("DELETE FROM elastic_dashboard_queries WHERE id = 'asset-coverage'");
    const oldSecret = process.env.NEXTAUTH_SECRET;
    process.env.NEXTAUTH_SECRET = randomBytes(32).toString("hex");
    assert.equal((await store.readDashboard(true)).storageReady, true, "Reconnect must remain available after secret rotation.");
    process.env.NEXTAUTH_SECRET = oldSecret;
    let finishPatch;
    patchHold = new Promise(resolve => { finishPatch = resolve; });
    const stalePatch = await jobs.enqueueDashboardJob("patch", { cve: patchPacket.cve }, "stale-patch-member");
    await waitFor(() => patchHold === null);
    await store.saveCrowdStrikeConnection(falconConnection, "patch-connection-change");
    finishPatch(patchPacket);
    await waitFor(async () => (await db.query("SELECT status FROM elastic_dashboard_jobs WHERE id = $1", [stalePatch.jobId])).rows[0].status === "failed");
    await assert.rejects(() => jobs.readDashboardJob(stalePatch.jobId, "stale-patch-member"), /connection changed/);
    assert.equal((await db.query("SELECT result FROM elastic_dashboard_jobs WHERE id = $1", [stalePatch.jobId])).rows[0].result, null);
    // Persist customer ownership without altering existing cached data or history.
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt = now() + interval '1 day'");
    const existingId = "extra";
    await db.query("INSERT INTO dashboard_daily_history (query_id,connection_revision,signature,day,value) VALUES ($1,1,'test','2026-10-01',42)",[existingId]);
    const beforeAssign=(await db.query("SELECT definition,result,refreshed_at FROM elastic_dashboard_queries WHERE id=$1",[existingId])).rows[0];
    const historyBefore=(await db.query("SELECT * FROM dashboard_daily_history WHERE query_id=$1",[existingId])).rows;
    await store.assignDashboardTile(existingId,"CO-A","member");
    const afterAssign=(await db.query("SELECT definition,result,refreshed_at FROM elastic_dashboard_queries WHERE id=$1",[existingId])).rows[0];
    assert.deepEqual(afterAssign,{...beforeAssign,definition:{...beforeAssign.definition,companyId:"CO-A"}});
    assert.deepEqual((await db.query("SELECT * FROM dashboard_daily_history WHERE query_id=$1",[existingId])).rows,historyBefore);
    assert.equal((await store.readDashboard(true,"CO-A")).queries.length,1);
    assert.equal((await store.readDashboard(true,"CO-B")).queries.length,0);
    assert.ok((await store.readDashboard(true)).queries.some(q=>q.id===existingId));
    await assert.rejects(()=>store.assignDashboardTile(existingId,"CO-B","member"),/another customer/);
    await assert.rejects(()=>store.assignDashboardTile(existingId,"MISSING","member"),/Customer not found/);
    await assert.rejects(()=>store.addDashboardTile({...beforeAssign.definition,id:existingId},"member","CO-B"),/does not belong/);
    await assert.rejects(()=>store.deleteDashboardTile(existingId,"member","CO-B"),/does not belong/);
    await assert.rejects(()=>store.reorderDashboardTiles({ids:[existingId]},"member","CO-B"),/tiles changed/);
    // Omitted company on an older client's edit keeps the saved assignment.
    const olderDefinition={...beforeAssign.definition}; delete olderDefinition.companyId;
    await store.addDashboardTile({...olderDefinition,id:existingId,title:"Customer-owned edit"},"member");
    await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.equal((await store.readDashboard(true,"CO-A")).queries[0].companyId,"CO-A");
    const created=await store.addDashboardTile({...contract.DEFAULT_COVERAGE,id:"customer-new",companyId:"CO-A"},"member","CO-B");
    assert.equal(created.query.companyId,"CO-B","selected report customer controls ownership");
    await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.ok((await store.readDashboard(true,"CO-B")).queries.some(q=>q.id==="customer-new"));
    assert.ok(!(await store.readDashboard(true,"CO-A")).queries.some(q=>q.id==="customer-new"));
    await store.saveQuery({...contract.DEFAULT_COVERAGE,id:"customer-new",title:"Queued edit"},"older-save-client");
    assert.equal((await store.readDashboard(true,"CO-B")).queries[0].companyId,"CO-B");
    await store.reorderDashboardTiles({ids:["customer-new"]},"member","CO-B");
    // A refresh already in flight cannot publish after an ownership update.
    let finishAssignmentRefresh;
    hold=new Promise(resolve=>{finishAssignmentRefresh=resolve;});
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt='2000-01-01',attempted_at='2000-01-01' WHERE id='priority-chart'");
    store.triggerRefresh(true,["priority-chart"]);
    await waitFor(()=>hold===null);
    const beforeRace=(await db.query("SELECT result FROM elastic_dashboard_queries WHERE id='priority-chart'")).rows[0].result;
    await store.assignDashboardTile("priority-chart","CO-A","member");
    finishAssignmentRefresh(numeric);
    await waitFor(()=>!globalThis.__elasticDashboard.ticking);
    assert.deepEqual((await db.query("SELECT result FROM elastic_dashboard_queries WHERE id='priority-chart'")).rows[0].result,beforeRace);
    // Startup installs exactly one daily snapshot tile and preserves user edits/deletion.
    await waitFor(() => !globalThis.__elasticDashboard.ticking);
    const dailyModule = await load("lib/dashboard-daily-trend.ts"); await dailyModule.evaluate();
    const { installDailyOpenVulnerabilityTile, DAILY_OPEN_VULNERABILITIES: daily } = dailyModule.namespace;
    await installDailyOpenVulnerabilityTile(db);
    await installDailyOpenVulnerabilityTile(db);
    let dailyRow = (await db.query("SELECT * FROM elastic_dashboard_queries WHERE id = $1", [daily.id])).rows[0];
    assert.equal(dailyRow.definition.query, "status:['open','reopen']");
    assert.equal(dailyRow.definition.refreshMinutes, 1440);
    assert.equal(dailyRow.result, null, "Installation must not invent a historical count");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_audit WHERE query_id = $1 AND action = 'query.daily-open-trend.installed'", [daily.id])).rows[0].count, 1);
    await store.saveQuery(daily, "daily-first-observation");
    await store.saveQuery(daily, "daily-same-day-observation");
    assert.equal((await db.query("SELECT count(*)::int AS count FROM dashboard_daily_history WHERE query_id = $1", [daily.id])).rows[0].count, 1);
    await db.query("UPDATE elastic_dashboard_queries SET definition = jsonb_set(definition, '{title}', '\"My daily trend\"') WHERE id = $1", [daily.id]);
    await installDailyOpenVulnerabilityTile(db);
    dailyRow = (await db.query("SELECT * FROM elastic_dashboard_queries WHERE id = $1", [daily.id])).rows[0];
    assert.equal(dailyRow.definition.title, "My daily trend");
    await store.deleteDashboardTile(daily.id, "daily-delete");
    await installDailyOpenVulnerabilityTile(db);
    assert.ok((await db.query("SELECT deleted_at FROM elastic_dashboard_queries WHERE id = $1", [daily.id])).rows[0].deleted_at);
    // Append ExPRT after every current tile, even when older tiles have NULL order.
    await db.query("UPDATE elastic_dashboard_queries SET display_order = NULL WHERE id = 'extra'");
    const beforeExprt = (await store.readDashboard(true)).queries.map(q => q.id);
    const exprtModule = await load("lib/dashboard-exprt-tile.ts"); await exprtModule.evaluate();
    const { installExprtRankedCveTile, EXPRT_RANKED_CVES: exprt } = exprtModule.namespace;
    await installExprtRankedCveTile(db);
    await installExprtRankedCveTile(db);
    assert.deepEqual((await store.readDashboard(true)).queries.map(q => q.id), [...beforeExprt, exprt.id]);
    assert.equal((await db.query("SELECT count(*)::int AS count FROM elastic_dashboard_audit WHERE query_id = $1", [exprt.id])).rows[0].count, 1);
    await db.query("UPDATE elastic_dashboard_queries SET definition = jsonb_set(definition, '{title}', '\"My ExPRT table\"') WHERE id = $1", [exprt.id]);
    await installExprtRankedCveTile(db);
    assert.equal((await db.query("SELECT definition FROM elastic_dashboard_queries WHERE id = $1", [exprt.id])).rows[0].definition.title, "My ExPRT table");
    await store.deleteDashboardTile(exprt.id, "delete-exprt");
    await installExprtRankedCveTile(db);
    assert.ok(!(await store.readDashboard(true)).queries.some(q => q.id === exprt.id));
    // Reviewed routing: transport is mocked; real cache/history/job persistence is exercised.
    await waitFor(() => !globalThis.__elasticDashboard.ticking && !globalThis.__elasticJobs.working);
    await db.query("UPDATE elastic_dashboard_queries SET next_attempt=now()+interval '1 day'");
    process.env.VULN_REVIEWED_QUERY_PROVIDERS='crowdstrike';
    const cid='a'.repeat(32), revision=await store.dashboardConnectionRevision('crowdstrike');
    reviewedRoutes=[{provider:'crowdstrike',companyId:'CO-A',sourceScope:cid,connectionRevision:revision,bindingKey:'proof-a'}];
    const reviewed={...falconDefinition,id:'reviewed',companyId:'CO-A',enabled:false};
    await assert.rejects(()=>store.previewQuery({...reviewed,companyId:'CO-B'},'wrong-owner'),/approved/);
    assert.equal(selectRoute(null,'CO-B'),null);
    assert.throws(()=>selectRoute(reviewedRoutes,'CO-A','b'.repeat(32),revision),/approved/);
    assert.throws(()=>selectRoute(reviewedRoutes,'CO-A',cid,revision+1),/approved/);
    await store.saveQuery(reviewed,'reviewed-save');assert.equal(lastQueryCid,cid);
    const scopedView=await store.readDashboard(true,'CO-A');
    assert.equal(scopedView.queries.find(q=>q.id==='reviewed').result.scopeKey,'proof-a');
    assert.notEqual(store.historySignature(reviewed,'proof-a'),store.historySignature(reviewed,'proof-b'));
    assert.notEqual(store.historySignature(reviewed,'proof-a'),store.historySignature({...reviewed,companyId:'CO-B'},'proof-a'));
    assert.equal(store.historySignature(reviewed),store.historySignature({...reviewed,companyId:'CO-B'}),'legacy history signatures unchanged');
    const rawResult=(await db.query("SELECT result FROM elastic_dashboard_queries WHERE id='reviewed'")).rows[0].result;
    globalThis.__elasticDashboard.running=2;
    try {
      const renamed=await store.addDashboardTile({...reviewed,title:'Renamed reviewed tile'},'rename-reviewed');
      assert.equal(renamed.query.result,null,'fast save response withholds unverified cache');
      assert.deepEqual((await db.query("SELECT result FROM elastic_dashboard_queries WHERE id='reviewed'")).rows[0].result,rawResult,'cosmetic edits retain stored cache');
    }finally{globalThis.__elasticDashboard.running=0;}

    reviewedRoutes=[{...reviewedRoutes[0],bindingKey:'proof-b'}];
    assert.equal((await store.readDashboard(true,'CO-A')).queries.find(q=>q.id==='reviewed').result,null);
    assert.deepEqual((await db.query("SELECT result FROM elastic_dashboard_queries WHERE id='reviewed'")).rows[0].result,rawResult,'old results retained');
    await assert.rejects(()=>store.assertQueryResultScope(reviewed,rawResult),/approval changed/);
    let finishReviewed;falconHold=new Promise(resolve=>finishReviewed=resolve);
    const pendingPreview=store.previewQuery(reviewed,'scope-race',true);
    await waitFor(()=>falconHold===null);reviewedRoutes=[{...reviewedRoutes[0],bindingKey:'proof-c'}];finishReviewed(falconResult);
    await assert.rejects(()=>pendingPreview,/approval changed/);
    patchPacket.tenantIds=[cid];patchPacket.hostScope=[JSON.stringify([cid,'host-1'])];
    const prepared=await store.preparePatchRequest({cve:patchPacket.cve,appCompanyId:'CO-A'},revision);
    assert.equal(lastPatchInput.tenantId,cid);assert.equal(prepared.queryScope.bindingKey,'proof-c');assert.equal(prepared.appCompanyId,'CO-A');
    await store.assertPatchRequestScope(prepared,revision);
    await assert.rejects(()=>store.assertPatchRequestScope({...prepared,queryScope:undefined},revision),/fresh/);
    await assert.rejects(()=>store.assertPatchRequestScope({...prepared,hostScope:[JSON.stringify(['foreign','host'])]},revision),/different customer/);
    await assert.rejects(()=>store.preparePatchRequest({cve:patchPacket.cve,appCompanyId:'CO-B'},revision),/approved/);
    reviewedRoutes=[{...reviewedRoutes[0],bindingKey:'proof-d'}];
    await assert.rejects(()=>store.assertPatchRequestScope(prepared,revision),/approval changed/);
    await store.assertPatchRequestScope({source:'stored-findings'},revision);
    // Jobs cannot return previously completed results under a replacement approval.
    const reviewedJob=await jobs.enqueueDashboardJob('preview',reviewed,'reviewed-job');await waitFor(()=>!globalThis.__elasticJobs.working);
    assert.equal((await jobs.readDashboardJob(reviewedJob.jobId,'reviewed-job')).result.scopeKey,'proof-d');
    reviewedRoutes=[{...reviewedRoutes[0],bindingKey:'proof-e'}];
    await assert.rejects(()=>jobs.readDashboardJob(reviewedJob.jobId,'reviewed-job'),/approval changed/);
    process.env.VULN_REVIEWED_QUERY_PROVIDERS='crowdstrike,elastic';
    const elasticRevision=await store.dashboardConnectionRevision('elastic');
    elasticRoutes=[{provider:'elastic',companyId:'CO-A',sourceScope:'["logs-alpha"]',connectionRevision:elasticRevision,bindingKey:'elastic-a'}];
    const esTile={...contract.DEFAULT_COVERAGE,id:'elastic-reviewed',companyId:'CO-A',enabled:false};
    const immediate=await store.addDashboardTile(esTile,'es-add');assert.equal(immediate.query.result,null);
    await assert.rejects(()=>store.previewQuery({...esTile,companyId:'CO-B'},'es-wrong'),/approved/);
    await store.saveQuery(esTile,'es-save');assert.deepEqual(lastElasticDatasets,['logs-alpha']);
    const inheritedJob=await jobs.enqueueDashboardJob('preview',{...esTile,companyId:undefined},'es-inherited');await waitFor(()=>!globalThis.__elasticJobs.working);
    assert.equal((await jobs.readDashboardJob(inheritedJob.jobId,'es-inherited')).result.scopeKey,'elastic-a');
    assert.equal((await store.readDashboard(true,'CO-A')).queries.find(q=>q.id===esTile.id).result.scopeKey,'elastic-a');
    assert.equal((await store.readDashboard(true,'CO-B')).availableSources.elastic,false);
    elasticRoutes=[{...elasticRoutes[0],bindingKey:'elastic-b'}];
    assert.equal((await store.readDashboard(true,'CO-A')).queries.find(q=>q.id===esTile.id).result,null);
    assert.ok((await db.query('SELECT result FROM elastic_dashboard_queries WHERE id=$1',[esTile.id])).rows[0].result,'old cache remains stored');
    let finishEs;hold=new Promise(resolve=>finishEs=resolve);
    const pendingEs=store.previewQuery(esTile,'es-race');await delay(100);elasticRoutes=[];finishEs(numeric);
    await assert.rejects(()=>pendingEs,/approval changed/);
    elasticRoutes=[{provider:'elastic',companyId:'CO-A',sourceScope:'["logs-alpha"]',connectionRevision:elasticRevision,bindingKey:'elastic-c'}];
    const esJob=await jobs.enqueueDashboardJob('preview',esTile,'es-job');await waitFor(()=>!globalThis.__elasticJobs.working);
    assert.equal((await jobs.readDashboardJob(esJob.jobId,'es-job')).result.scopeKey,'elastic-c');
    elasticRoutes=[{...elasticRoutes[0],bindingKey:'elastic-d'}];
    await assert.rejects(()=>jobs.readDashboardJob(esJob.jobId,'es-job'),/approval changed/);
    const currentFalcon=(await store.readDashboard(true,'CO-A')).queries.find(q=>q.id==='reviewed').result;
    // A previously queued refresh may already have completed while the Elastic
    // cases ran. A current approved refresh is valid; an old proof never is.
    assert.ok(currentFalcon===null||currentFalcon.scopeKey===reviewedRoutes[0].bindingKey,
      'separate CrowdStrike result is withheld or bears its current approval');
    reviewedRoutes=null;elasticRoutes=null;delete process.env.VULN_REVIEWED_QUERY_PROVIDERS;
    // Leave the isolated DB unconnected for the subsequent HTTP authorization checks.
    await db.query("DELETE FROM elastic_dashboard_connection");
    await db.query("DELETE FROM dashboard_source_connections; DELETE FROM dashboard_daily_history; DELETE FROM elastic_dashboard_queries WHERE definition->>'source' = 'crowdstrike'");
  } finally { delete process.env.VULN_REVIEWED_QUERY_PROVIDERS; await db.end(); }
});
