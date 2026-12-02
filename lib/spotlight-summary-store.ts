import type { Pool, PoolClient } from "pg";
import {optionalPriorityThreats} from "./patch-priority-threats";
import { importFreshness, validateSourceRead, type CustomerSourceRead, type CustomerSourceReadRequest, type SourceCveRow } from "./customer-source-read-model";
import { createSpotlightSummaryAccumulator, SPOTLIGHT_SUMMARY_VERSION as VERSION, spotlightSummaryDefinition,
  summaryCount, summaryLimits, validateSpotlightSummary, matchesSpotlightTenant, type SpotlightSummary, type SummaryInput } from "./spotlight-summary-model";

type Database = Pick<Pool, "connect">;
const LOCK = 804244;
function iso(value: Date | string) { return new Date(value).toISOString(); }
async function beginRead(client: PoolClient) {
  await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
  await client.query("SET LOCAL statement_timeout='15s'");
  await client.query("SET LOCAL lock_timeout='2s'");
  await client.query("SET LOCAL idle_in_transaction_session_timeout='30s'");
}
async function metadata(client: PoolClient, companyId: string) {
  return (await client.query(`SELECT c.run_id,r.id AS owned_run,r.status,r.finished_at,r.checkpoint_version,r.expected_count,r.hydrated_count,
    latest.status AS latest_status,latest.started_at AS latest_started_at,latest.finished_at AS latest_finished_at
    FROM (SELECT $1::text AS company_id) scope
    LEFT JOIN public.spotlight_import_current c ON c.tenant_key=scope.company_id
    LEFT JOIN public.spotlight_import_runs r ON r.id=c.run_id AND r.tenant_key=scope.company_id
    LEFT JOIN LATERAL (SELECT status,started_at,finished_at FROM public.spotlight_import_runs
      WHERE tenant_key=scope.company_id ORDER BY started_at DESC,id DESC LIMIT 1) latest ON true`, [companyId])).rows[0];
}

/** Explicit injected service only. No initializer, route, scheduler or production pool.
 * Build in a dedicated worker with at least two pool connections; never a page request.
 */
export function createSpotlightSummaryStore(db: Database) {
  async function build(companyId: string, actor: string, options: {
    limits?: typeof summaryLimits; expectedRunId?: string; signal?: AbortSignal;
    checkpoint?: (scanned: number) => Promise<void>;
    beforePublish?: (client: PoolClient) => Promise<void>;
  } = {}) {
    validateSourceRead({ companyId, now: new Date(), staleAfterMs: 86400000 });
    if (!actor || actor.length > 200 || /[\r\n\x00]/.test(actor)) throw new Error("A valid summary builder identity is required.");
    const writer = await db.connect(); let source: PoolClient | undefined, locked = false, destroy = false;
    const started = Date.now();
    const deadline = () => {
      if (options.signal?.aborted) throw new Error("Summary worker stopped; previous summary retained.");
      if (Date.now()-started > 900000) throw new Error("Summary build exceeded fifteen minutes; previous summary retained.");
    };
    try {
      // A single summary build across workers limits memory and source database load.
      locked = (await writer.query("SELECT pg_try_advisory_lock($1,1) AS acquired", [LOCK])).rows[0]?.acquired === true;
      if (!locked) return { state: "busy" as const };
      await writer.query("SELECT 1 FROM public.spotlight_summary_generations LIMIT 0"); // explicit migration required
      source = await db.connect(); await beginRead(source);
      const current = await metadata(source, companyId);
      if (!current?.run_id) { await source.query("COMMIT"); return { state: "no-completed-import" as const }; }
      if (!current.owned_run || current.status !== "completed" || !current.finished_at) throw new Error("Invalid completed source generation.");
      const runId = String(current.run_id);
      if (options.expectedRunId && options.expectedRunId !== runId) {
        await source.query("COMMIT"); return { state: "superseded" as const, runId: options.expectedRunId };
      }
      deadline(); await options.checkpoint?.(0);
      const previous = (await writer.query(`SELECT run_id,model_version FROM public.spotlight_summary_current WHERE company_id=$1`, [companyId])).rows[0];
      if (previous?.run_id === runId && previous.model_version === VERSION) {
        await source.query("COMMIT"); return { state: "reused" as const, runId };
      }
      const verified = Number(current.checkpoint_version) >= 2;
      const expected = verified ? summaryCount(current.expected_count) : null;
      if (verified && expected !== summaryCount(current.hydrated_count)) throw new Error("Source generation count mismatch.");
      const limits = options.limits ?? summaryLimits;
      const savedThreats=await optionalPriorityThreats(source);
      const accumulator = createSpotlightSummaryAccumulator(companyId, limits,savedThreats.threats);
      if (expected !== null && expected > limits.records) throw new Error("Summary record limit exceeded.");
      let after: { tenant_key: string; source_id: string } | undefined;
      for (;;) {
        deadline(); await options.checkpoint?.(accumulator.scanned);
        // Walk the whole run in primary-key order; filtering by tenant would hide misplaced rows.
        const rows: (SummaryInput & { tenant_key: string })[] = (await source.query(`SELECT r.tenant_key,r.source_id,r.cve,r.status,r.company_id,
          v.id,v.cid,v.aid,v.status AS raw_status,v.cve->>'id' AS raw_cve,v.cve->>'severity' AS raw_severity,
          v.cve->'base_score' AS score,v.suppression_info->'is_suppressed' AS suppressed,
          jsonb_build_object('id',v.id,'cid',v.cid,'aid',v.aid,'status',v.status,'updated_timestamp',v.updated_timestamp,'host_info',v.host_info,'apps',COALESCE(v.apps,'[]'::jsonb),'remediation',v.remediation,
            'cve',jsonb_build_object('id',v.cve->'id','severity',v.cve->'severity','base_score',v.cve->'base_score',
              'exprt_rating',v.cve->'exprt_rating','exploit_status',v.cve->'exploit_status','cisa_info',v.cve->'cisa_info','is_cisa_kev',v.cve->'is_cisa_kev',
              'exploitability_score',v.cve->'exploitability_score')) AS patch,
          (r.status='closed' AND r.cve='CS-'||r.source_id AND
            r.raw=jsonb_build_object('id',r.source_id,'unresolved',true)) AS local_placeholder
          FROM (SELECT tenant_key,source_id,cve,status,company_id,raw FROM public.spotlight_import_records
            WHERE run_id=$1 ${after ? "AND (tenant_key,source_id)>($2,$3)" : ""}
            ORDER BY tenant_key,source_id LIMIT 2000) r
          CROSS JOIN LATERAL jsonb_to_record(r.raw) AS v(id text,cid jsonb,aid jsonb,status text,updated_timestamp text,cve jsonb,suppression_info jsonb,apps jsonb,remediation jsonb,host_info jsonb)
          ORDER BY r.tenant_key,r.source_id`, after ? [runId, after.tenant_key, after.source_id] : [runId])).rows;
        if (!rows.length) break;
        for (const row of rows) {
          if (row.tenant_key !== companyId || row.company_id !== companyId) throw new Error("Source generation ownership mismatch.");
          accumulator.add(row);
        }
        const next = rows.at(-1)!;
        if (next.tenant_key === after?.tenant_key && next.source_id === after.source_id) throw new Error("Summary source cursor did not advance.");
        after = { tenant_key: next.tenant_key, source_id: next.source_id };
      }
      const artifact = accumulator.finish();
      if(savedThreats.notice)artifact.topFixes.priorityWorklist!.notices.push(savedThreats.notice);
      const total = artifact.scanned;
      if (expected !== null && total !== expected) throw new Error("Summary scan did not cover the completed source generation count.");
      deadline(); await source.query("COMMIT");
      source.release(); source = undefined;
      await writer.query("BEGIN");
      await writer.query("SET LOCAL statement_timeout='15s'");
      await writer.query("SET LOCAL lock_timeout='2s'");
      await writer.query("SET LOCAL idle_in_transaction_session_timeout='30s'");
      // The short publication transaction pins the source pointer. A new import
      // committed during the scan supersedes this build; do not move the summary backwards.
      const head = (await writer.query(`SELECT c.run_id,r.status FROM public.spotlight_import_current c
        JOIN public.spotlight_import_runs r ON r.id=c.run_id AND r.tenant_key=c.tenant_key
        WHERE c.tenant_key=$1 FOR SHARE OF c`, [companyId])).rows[0];
      if (head?.run_id !== runId || head.status !== "completed") {
        await writer.query("ROLLBACK"); return { state: "superseded" as const, runId };
      }
      await writer.query(`INSERT INTO public.spotlight_summary_generations
        (company_id,run_id,model_version,source_completed_at,source_rows,count_verification,summary,cve_count,built_by)
        VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`, [companyId, runId, VERSION, current.finished_at, total,
        verified ? "import-count-reconciled" : "completion-marker-only", JSON.stringify({ ...artifact.summary, vendorScope: artifact.vendorScope, topFixes: artifact.topFixes, patchActions: artifact.patchActions, patchEvidenceError: artifact.patchEvidenceError }), artifact.rows.length, actor]);
      for (let offset=0; offset<artifact.rows.length; offset+=500) {
        deadline(); await options.checkpoint?.(artifact.scanned);
        await writer.query(`INSERT INTO public.spotlight_summary_cves(company_id,run_id,model_version,cve,severity,cvss,affected_devices,source_instances)
          SELECT $1,$2,$3,v.cve,v.severity,v.cvss,v.devices,v.findings FROM jsonb_to_recordset($4::jsonb)
          v(cve text,severity text,cvss double precision,devices bigint,findings bigint)`, [companyId,runId,VERSION,
          JSON.stringify(artifact.rows.slice(offset,offset+500).map(v => ({ cve:v.cve,severity:v.severity,cvss:v.cvss,devices:v.affectedDevices,findings:v.sourceInstances })))]);
      }
      deadline(); await options.beforePublish?.(writer);
      await writer.query(`INSERT INTO public.spotlight_summary_current(company_id,run_id,model_version) VALUES($1,$2,$3)
        ON CONFLICT(company_id) DO UPDATE SET run_id=EXCLUDED.run_id,model_version=EXCLUDED.model_version`, [companyId,runId,VERSION]);
      await writer.query("COMMIT");
      return { state: "built" as const, runId, sourceRows: total, cves: artifact.rows.length, elapsedMs: Date.now()-started };
    } catch (error) {
      await source?.query("ROLLBACK").catch(() => {}); await writer.query("ROLLBACK").catch(() => {}); throw error;
    } finally {
      source?.release();
      if (locked) await writer.query("SELECT pg_advisory_unlock($1,1)", [LOCK]).catch(() => { destroy = true; });
      writer.release(destroy);
    }
  }

  async function read(request: CustomerSourceReadRequest): Promise<CustomerSourceRead> {
    const { companyId, now, staleAfterMs, offset, limit } = validateSourceRead(request);
    const base = { version: 1 as const, companyId, source: "crowdstrike" as const, scope: "saved-source-generation" as const,
      definition: spotlightSummaryDefinition, latestAttempt: null as CustomerSourceRead["latestAttempt"], projection: undefined as CustomerSourceRead["projection"] };
    const unavailable = (state: "not-installed" | "no-completed-import" | "summary-pending" | "inconsistent"): CustomerSourceRead =>
      ({ ...base, state, generation: null, summary: null, cves: null });
    const client = await db.connect();
    try {
      await beginRead(client);
      const ready = (await client.query(`SELECT to_regclass('public.spotlight_summary_current') IS NOT NULL
        AND to_regclass('public.spotlight_summary_generations') IS NOT NULL AND to_regclass('public.spotlight_summary_cves') IS NOT NULL
        AND to_regclass('public.spotlight_import_current') IS NOT NULL AND to_regclass('public.spotlight_import_runs') IS NOT NULL AS ready`)).rows[0]?.ready;
      let result: CustomerSourceRead;
      if (!ready) result = unavailable("not-installed");
      else {
        const current = await metadata(client, companyId);
        if (["running","completed","failed"].includes(current?.latest_status)) base.latestAttempt = { status: current.latest_status === "completed" ? "succeeded" : current.latest_status,
          startedAt: iso(current.latest_started_at), finishedAt: current.latest_finished_at == null ? null : iso(current.latest_finished_at) };
        if (!current?.run_id) result = unavailable("no-completed-import");
        else if (!current.owned_run || current.status !== "completed" || !current.finished_at) result = unavailable("inconsistent");
        else {
          const saved = (await client.query(`SELECT g.company_id,g.run_id,g.model_version,g.source_completed_at,g.source_rows,g.count_verification,g.cve_count,g.built_at,
            g.summary-'patchActions'-'topFixes'-'patchEvidenceError' AS summary FROM public.spotlight_summary_current p JOIN public.spotlight_summary_generations g
            ON g.company_id=p.company_id AND g.run_id=p.run_id AND g.model_version=p.model_version
            WHERE p.company_id=$1 AND p.model_version IN (3,4,5,6,$2)`, [companyId, VERSION])).rows[0];
          base.projection = { state: saved?.run_id === current.run_id && saved.model_version === VERSION ? "ready" : "pending", currentImportId: current.run_id,
            builtAt: saved ? iso(saved.built_at) : null, modelVersion: VERSION };
          if (!saved) result = unavailable("summary-pending");
          else if (request.spotlightTenant && (saved.run_id !== current.run_id ||
              !matchesSpotlightTenant(saved.summary?.vendorScope, request.spotlightTenant, saved.source_rows))) result = unavailable("inconsistent");
          else {
            const aggregate = (await client.query(`SELECT severity,COUNT(*) AS cves,SUM(affected_devices) AS devices,SUM(source_instances) AS findings
              FROM public.spotlight_summary_cves WHERE company_id=$1 AND run_id=$2 AND model_version=$3 GROUP BY severity`, [companyId,saved.run_id,saved.model_version])).rows;
            const page = (await client.query(`SELECT cve,severity,cvss,affected_devices,source_instances FROM public.spotlight_summary_cves
              WHERE company_id=$1 AND run_id=$2 AND model_version=$3 ORDER BY severity_rank DESC,affected_devices DESC,cve LIMIT $4 OFFSET $5`,
              [companyId,saved.run_id,saved.model_version,limit,offset])).rows;
            try {
              // Vendor CID is private routing evidence, never browser metadata.
              const { vendorScope: _privateScope, topFixes: _fixes, patchActions: _privateActions, ...summary } = saved.summary as SpotlightSummary & { vendorScope?: unknown; topFixes?: unknown; patchActions?: unknown };
              const deviceCveFindings = validateSpotlightSummary(summary, aggregate);
              if (summaryCount(saved.cve_count) !== summary.uniqueCves || page.length !== Math.min(limit,Math.max(0,summary.uniqueCves-offset))) throw new Error("Incomplete summary page.");
              if (summaryCount(saved.source_rows) < summary.sourceInstances + summaryCount(summary.excludedSuppressedInstances) + summary.excludedNonCveInstances) throw new Error("Invalid source row count.");
              const rows: SourceCveRow[] = page.map(v => ({ cve:v.cve,severity:v.severity,cvss:v.cvss,affectedDevices:summaryCount(v.affected_devices),sourceInstances:summaryCount(v.source_instances) }));
              const completedAt = iso(saved.source_completed_at);
              result = { ...base, state: "available", generation: { id:saved.run_id,completedAt,clock:"import-completion",
                connectionRevision:null,importRevision:null,revisionMatches:null,countVerification:saved.count_verification,...importFreshness(completedAt,now,staleAfterMs) },
                summary:{...summary,severity:{...summary.severity,deviceCveFindings}}, cves:{rows,total:summary.uniqueCves,offset,limit} };
            } catch { result = unavailable("inconsistent"); }
          }
        }
      }
      await client.query("COMMIT"); return result;
    } catch (error) { await client.query("ROLLBACK").catch(() => {}); throw error; } finally { client.release(); }
  }
  return { build, read };
}

// Returns the number of active (non-suppressed) Spotlight vulnerability
// instances per company from the latest completed summary. Used by the
// companies list to show a live count instead of the stale in-memory store
// value for tenants whose authoritative source is CrowdStrike Spotlight.
export async function getSpotlightOpenFindingsByCompany(db: Database): Promise<Map<string, number>> {
  const client = await db.connect();
  try {
    await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
    await client.query("SET LOCAL statement_timeout='5s'");
    await client.query("SET LOCAL lock_timeout='1s'");
    const tables = (await client.query(
      "SELECT to_regclass('public.spotlight_summary_current') AS sc, to_regclass('public.spotlight_summary_generations') AS sg"
    )).rows[0];
    if (!tables?.sc || !tables?.sg) { await client.query("COMMIT"); return new Map(); }
    const rows = (await client.query(`
      SELECT sc.company_id, (sg.summary->>'sourceInstances')::bigint AS instances
      FROM public.spotlight_summary_current sc
      JOIN public.spotlight_summary_generations sg
        ON sg.company_id = sc.company_id
        AND sg.run_id = sc.run_id
        AND sg.model_version = sc.model_version
      WHERE (sg.summary->>'sourceInstances')::bigint > 0
    `)).rows;
    await client.query("COMMIT");
    return new Map(rows.map((r: { company_id: string; instances: string | number }) => [r.company_id, Number(r.instances)]));
  } catch (error) { await client.query("ROLLBACK").catch(() => {}); throw error; }
  finally { client.release(); }
}
