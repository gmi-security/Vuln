import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { SourceTextModule } from "node:vm";
import test from "node:test";
import ts from "typescript";

const source = await readFile(new URL("../lib/dashboard-browser-client.ts", import.meta.url), "utf8");
const loadedVmModule = new SourceTextModule(ts.transpileModule(source, {
  compilerOptions: { target: ts.ScriptTarget.ES2022, module: ts.ModuleKind.ESNext },
}).outputText);
await loadedVmModule.link(() => { throw new Error("Unexpected dependency"); });
await loadedVmModule.evaluate();
const { readDashboardResponse, dashboardRequest } = loadedVmModule.namespace;
const json = (data, status = 200) => new Response(JSON.stringify(data), { status, headers: { "Content-Type": "application/json" } });
const html = (status = 502) => new Response("<!DOCTYPE html><html>private proxy details</html>", { status, headers: { "Content-Type": "text/html" } });

test("HTML and malformed responses yield readable status messages without leaking the page", async () => {
  for (const response of [html(), html(200), html(504), new Response("<!DOCTYPE html>", { headers: { "Content-Type": "application/json" } }), json(null), json([])]) {
    await assert.rejects(() => readDashboardResponse(response), (error) => {
      assert.match(error.message, /HTTP (200|502|504)/);
      assert.doesNotMatch(error.message, /Unexpected token|DOCTYPE|private proxy|JSON/);
      return true;
    });
  }
});

test("session failures and login redirects explain how to recover", async () => {
  await assert.rejects(() => readDashboardResponse(json({ error: "Unauthorized" }, 401)), /Sign in again/);
  const login = html(200);
  Object.defineProperties(login, { url: { value: "https://app.example/login?callbackUrl=test" }, redirected: { value: true } });
  await assert.rejects(() => readDashboardResponse(login), /Sign in again/);
  await assert.rejects(() => readDashboardResponse(json({ error: "Invalid request origin." }, 403)), /Invalid request origin/);
  await assert.rejects(() => readDashboardResponse(json({ error: "Unsupported FQL field." }, 400)), /Unsupported FQL field/);
  assert.deepEqual(await readDashboardResponse(json({ saved: true, query: { id: "tile" } }, 201)), { saved: true, query: { id: "tile" } });
});

async function withFetch(replies, work) {
  const original = globalThis.fetch, calls = [];
  globalThis.fetch = async (url, init) => {
    calls.push({ url, init });
    const next = replies.shift();
    if (next instanceof Error) throw next;
    assert.ok(next, "Unexpected retry"); return next;
  };
  try { await work(calls); } finally { globalThis.fetch = original; }
}

test("background reads retry a transient gateway failure, then recover", async () => {
  await withFetch([html(502), json({ queries: [] })], async (calls) => {
    assert.deepEqual(await dashboardRequest(""), { queries: [] });
    assert.equal(calls.length, 2);
    assert.equal(calls[0].init.headers.Accept, "application/json");
    assert.ok(calls[0].init.signal instanceof AbortSignal);
  });
  // A background job is polled every few seconds for up to 15 minutes, so a
  // single blip is expected, not exceptional — only a failure that persists
  // across every retry should surface as a real outage.
  await withFetch([html(503), html(503), html(503), html(503), html(503)], async (calls) => {
    await assert.rejects(() => dashboardRequest("jobs/test"), /HTTP 503/);
    assert.equal(calls.length, 5);
  });
  await withFetch([json({ error: "Unauthorized" }, 401)], async (calls) => {
    await assert.rejects(() => dashboardRequest(""), /Sign in again/);
    assert.equal(calls.length, 1);
  });
});

test("a poll surviving several consecutive network failures still recovers", async () => {
  // The failure mode that mattered in production: a raw fetch() throw (proxy
  // reset, dropped connection) rather than an HTTP error status, repeated a
  // few times in a row over a long-running job poll — must not abandon the
  // poll and discard minutes of already-completed background work.
  await withFetch(
    [new TypeError("network"), new TypeError("network"), new TypeError("network"), json({ status: "running" })],
    async (calls) => {
      assert.deepEqual(await dashboardRequest("jobs/test"), { status: "running" });
      assert.equal(calls.length, 4);
    },
  );
});

test("save, preview and delete requests are never automatically replayed", async () => {
  for (const [path, method] of [["queries", "POST"], ["preview", "POST"], ["queries/test", "DELETE"]]) {
    for (const failure of [html(502), new TypeError("Network unavailable")]) {
      await withFetch([failure], async (calls) => {
        await assert.rejects(() => dashboardRequest(path, { method }), /HTTP 502|did not confirm/);
        assert.equal(calls.length, 1);
      });
    }
  }
});

test("an explicit non-retryable CVE timeout is surfaced after one request", async () => {
  const message="Saved CVE evidence took too long to load.";
  await withFetch([json({error:message,retryable:false},504),json({unexpected:'automatic retry'})],async calls=>{
    await assert.rejects(()=>dashboardRequest("customer-cve?companyId=CO-A&cve=CVE-2026-1234"),error=>error.message===message);
    assert.equal(calls.length,1);
  });
});

test("an abandoned dashboard read never starts or retries another request", async () => {
  const controller = new AbortController();
  controller.abort();
  await withFetch([json({ queries: [] })], async calls => {
    await assert.rejects(() => dashboardRequest("", { signal: controller.signal }), error => error.name === "AbortError");
    assert.equal(calls.length, 0);
  });
});

test("unmount cancellation reaches the active fetch and does not become a retryable outage", async () => {
  const original = globalThis.fetch, controller = new AbortController();
  let calls = 0, requestSignal;
  globalThis.fetch = async (url, init) => {
    calls++; requestSignal = init.signal;
    controller.abort();
    if (init.signal.aborted) throw init.signal.reason;
    return json({ queries: [] });
  };
  try {
    await assert.rejects(() => dashboardRequest("", { signal: controller.signal }), error => error.name === "AbortError");
    assert.equal(requestSignal.aborted, true);
    assert.equal(calls, 1);
  } finally { globalThis.fetch = original; }
});

test("a worklist's 45-second deadline is not silently shortened to the ordinary 20-second request limit", async () => {
  const originalTimeout=AbortSignal.timeout,originalFetch=globalThis.fetch,timers=[];
  AbortSignal.timeout=ms=>{const controller=new AbortController();timers.push({ms,controller});return controller.signal;};
  const pending=Promise.withResolvers();
  const controller=new AbortController();let request;
  globalThis.fetch=async(_url,init)=>{
    await pending.promise;
    init.signal.throwIfAborted();
    return json({rows:[{id:'complete'}]});
  };
  try {
    request=dashboardRequest('patch-priority?companyId=fixture',{signal:controller.signal},45_000);
    // Simulate the 26-second cold calculation seen in production.
    for(const timer of timers)if(timer.ms<=26_000)timer.controller.abort();
    assert.equal(timers[0].controller.signal.aborted,false,'cold worklist must still be allowed to finish');
    pending.resolve();assert.deepEqual(await request,{rows:[{id:'complete'}]});
    await dashboardRequest('jobs/test');assert.equal(timers[1].ms,20_000,'ordinary requests keep their existing bound');
  } finally {controller.abort();pending.resolve();await request?.catch(()=>{});AbortSignal.timeout=originalTimeout;globalThis.fetch=originalFetch;}
});
