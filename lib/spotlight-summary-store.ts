import type { Pool, PoolClient } from "pg";
import {optionalPriorityThreats} from "./patch-priority-threats";
import { importFreshness, validateSourceRead, type CustomerSourceRead, type CustomerSourceReadRequest, type SourceCveRow } from "./customer-source-read-model";
import { createSpotlightSummaryAccumulator, SPOTLIGHT_SUMMARY_VERSION as VERSION, spotlightSummaryDefinition,
  summaryCount, summaryLimits, validateSpotlightSummary, matchesSpotlightTenant, type SpotlightSummary, type SummaryInput } from "./spotlight-summary-model";
import { spotlightFindingBatches, type FalconTenant, type SpotlightFinding } from "./crowdstrike";

type Database = Pick<Pool, "connect">;
const LOCK = 804244;
function iso(value: Date | string) { return new Date(value).toISOString(); }
async function beginRead(client: PoolClient) {
  await client.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
  await client.query("SET LOCAL statement_timeout='15s'");
  await client.query("SET LOCAL lock_timeout='2s'");
  await client.query("SET LOCAL idle_in_transaction_session_timeout='30s'");
}

function findingToSummaryInput(finding: SpotlightFinding, companyId: string): SummaryInput {
  const raw = (finding.raw ?? {}) as Record<string, unknown>;
  if (raw.unresolved === true) {
    return { source_id: finding.id, company_id: companyId, cve: finding.cve, status: "closed",
      id: finding.id, cid: null, aid: null, raw_status: "closed", raw_cve: null, raw_severity: null,
      score: null, suppressed: null, local_placeholder: true };
  }
  const rawCve = (raw.cve ?? {}) as Record<string, unknown>;
  const suppInfo = (raw.suppression_info ?? {}) as Record<string, unknown>;
  return {
    source_id: finding.id, company_id: companyId, cve: finding.cve, status: finding.status,
    id: raw.id, cid: raw.cid ?? null, aid: raw.aid ?? null,
    raw_status: raw.status ?? finding.status, raw_cve: rawCve.id ?? null,
    raw_severity: rawCve.severity ?? null, score: rawCve.base_score ?? null,
    suppressed: suppInfo.is_suppressed ?? null, local_placeholder: false,
    patch: { id: raw.id, cid: raw.cid, aid: raw.aid, status: raw.status,
      updated_timestamp: raw.updated_timestamp, host_info: raw.host_info,
      apps: Array.isArray(raw.apps) ? raw.apps : [],
      remediation: raw.remediation,
      cve: { id: rawCve.id, severity: rawCve.severity, base_score: rawCve.base_score,
        exprt_rating: rawCve.exprt_rating, exploit_status: rawCve.exploit_status,
        cisa_info: rawCve.cisa_info, is_cisa_kev: rawCve.is_cisa_kev,
        exploitability_score: rawCve.exploitability_score } },
  };
}

/** Explicit injected service only. No initializer, route, scheduler or production pool.
 * Build in a dedicated worker with at least two pool connections; never a page request.
 */
export function createSpotlightSummaryStore(db: Database) {
  async function build(companyId: string, actor: string, options: {
    tenant: FalconTenant; runId: string;
    limits?: typeof summaryLimits; signal?: AbortSignal;
    checkpoint?: (scanned: number) => Promise<void>;
    beforePublish?: (client: PoolClient) => Promise<void>;
  }) {
    validateSourceRead({ companyId, now: new Date(), staleAfterMs: 86400000 });
    if (!actor || actor.length > 200 || /[\r\n\x00]/.test(actor)) throw new Error("A valid summary builder identity is required.");
    const writer = await db.connect(); let locked = false, destroy = false;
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
      const previous = (await writer.query(`SELECT run_id,model_version FROM public.spotlight_summary_current WHERE company_id=$1`, [companyId])).rows[0];
      if (previous?.run_id === options.runId && previous.model_version === VERSION) {
        return { state: "reused" as const, runId: options.runId };
      }
      const limits = options.limits ?? summaryLimits;
      // Load threat enrichment in a brief read transaction before the API scan begins.
      await writer.query("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY");
      await writer.query("SET LOCAL statement_timeout='15s'");
      const savedThreats = await optionalPriorityThreats(writer);
      await writer.query("COMMIT");
      const accumulator = createSpotlightSummaryAccumulator(companyId, limits, savedThreats.threats);
      deadline(); await options.checkpoint?.(0);
      for await (const batch of spotlightFindingBatches(options.tenant)) {
        deadline();
        await options.checkpoint?.(accumulator.scanned);
        for (const finding of batch) {
          accumulator.add(findingToSummaryInput(finding, companyId));
        }
      }
      const artifact = accumulator.finish();
      if (savedThreats.notice) artifact.topFixes.priorityWorklist!.notices.push(savedThreats.notice);
      const total = artifact.scanned;
      const sourceCompletedAt = new Date();
      deadline();
      await writer.query("BEGIN");
      await writer.query("SET LOCAL statement_timeout='15s'");
      await writer.query("SET LOCAL lock_timeout='2s'");
      await writer.query("SET LOCAL idle_in_transaction_session_timeout='30s'");
      await writer.query(`INSERT INTO public.spotlight_summary_generations
        (company_id,run_id,model_version,source_completed_at,source_rows,count_verification,summary,cve_count,built_by)
        VALUES($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9)`, [companyId, options.runId, VERSION, sourceCompletedAt, total,
        "api-scan-complete", JSON.stringify({ ...artifact.summary, vendorScope: artifact.vendorScope, topFixes: artifact.topFixes, patchActions: artifact.patchActions, patchEvidenceError: artifact.patchEvidenceError }), artifact.rows.length, actor]);
      for (let offset=0; offset<artifact.rows.length; offset+=500) {
        deadline(); await options.checkpoint?.(artifact.scanned);
        await writer.query(`INSERT INTO public.spotlight_summary_cves(company_id,run_id,model_version,cve,severity,cvss,affected_devices,source_instances)
          SELECT $1,$2,$3,v.cve,v.severity,v.cvss,v.devices,v.findings FROM jsonb_to_recordset($4::jsonb)
          v(cve text,severity text,cvss double precision,devices bigint,findings bigint)`, [companyId,options.runId,VERSION,
          JSON.stringify(artifact.rows.slice(offset,offset+500).map(v => ({ cve:v.cve,severity:v.severity,cvss:v.cvss,devices:v.affectedDevices,findings:v.sourceInstances })))]);
      }
      deadline(); await options.beforePublish?.(writer);
      await writer.query(`INSERT INTO public.spotlight_summary_current(company_id,run_id,model_version) VALUES($1,$2,$3)
        ON CONFLICT(company_id) DO UPDATE SET run_id=EXCLUDED.run_id,model_version=EXCLUDED.model_version`, [companyId,options.runId,VERSION]);
      await writer.query("COMMIT");
      return { state: "built" as const, runId: options.runId, sourceRows: total, cves: artifact.rows.length, elapsedMs: Date.now()-started };
    } catch (error) {
      await writer.query("ROLLBACK").catch(() => {}); throw error;
    } finally {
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
        AND to_regclass('public.spotlight_summary_jobs') IS NOT NULL AS ready`)).rows[0]?.ready;
      let result: CustomerSourceRead;
      if (!ready) result = unavailable("not-installed");
      else {
        const latestJob = (await client.query(`SELECT status,started_at,finished_at FROM public.spotlight_summary_jobs
          WHERE company_id=$1 AND model_version=$2 ORDER BY created_at DESC,run_id DESC LIMIT 1`, [companyId, VERSION])).rows[0];
        if (latestJob && ["running","succeeded","failed","retry"].includes(latestJob.status)) {
          base.latestAttempt = { status: latestJob.status === "succeeded" ? "succeeded" : latestJob.status === "failed" ? "failed" : "running",
            startedAt: latestJob.started_at ? iso(latestJob.started_at) : iso(new Date()),
            finishedAt: latestJob.finished_at == null ? null : iso(latestJob.finished_at) };
        }
        const saved = (await client.query(`SELECT g.company_id,g.run_id,g.model_version,g.source_completed_at,g.source_rows,g.count_verification,g.cve_count,g.built_at,
          g.summary-'patchActions'-'topFixes'-'patchEvidenceError' AS summary FROM public.spotlight_summary_current p JOIN public.spotlight_summary_generations g
          ON g.company_id=p.company_id AND g.run_id=p.run_id AND g.model_version=p.model_version
          WHERE p.company_id=$1 AND p.model_version IN (3,4,5,6,$2)`, [companyId, VERSION])).rows[0];
        base.projection = { state: saved?.model_version === VERSION ? "ready" : "pending",
          currentImportId: saved?.run_id ?? latestJob?.run_id ?? null,
          builtAt: saved ? iso(saved.built_at) : null, modelVersion: VERSION };
        if (!saved) result = unavailable("summary-pending");
        else if (request.spotlightTenant && !matchesSpotlightTenant(saved.summary?.vendorScope, request.spotlightTenant, saved.source_rows)) result = unavailable("inconsistent");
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
