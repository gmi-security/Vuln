import { withDurablePlatformMutation } from "@/lib/platform-mutation-route";
import { NextResponse } from "next/server";
import { createCompany, ensureHydrated, listCompanies } from "@/lib/store";
import { elasticVulnEnabled } from "@/lib/elastic-vuln-server";
import { getRiskSummaryByCompany, riskScoringDatabase } from "@/lib/risk-scoring-store";
import { getSpotlightOpenFindingsByCompany } from "@/lib/spotlight-summary-store";
import { applicationDatabase } from "@/lib/persist";
import { attachCompanyCveCounts } from "@/lib/company-cve-counts";
import { stringFieldError } from "@/lib/validate";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  await ensureHydrated();
  const companies = listCompanies();
  // Merge in the real RBVM risk figures (finding_risk) alongside the legacy
  // composite score -- best-effort: a company list must never break because
  // the risk-scoring database is unreachable or a tenant has no Spotlight
  // data yet (undefined, not 0, for "never scored").
  if (elasticVulnEnabled()) {
    try {
      const db = await riskScoringDatabase();
      const summaries = await getRiskSummaryByCompany(db);
      for (const company of companies) {
        const summary = summaries.get(company.id);
        if (summary) { company.swath1Open = summary.swath1Open; company.totalOpenRisk = summary.totalOpenRisk; }
      }
    } catch (err) {
      console.error("[companies] could not load RBVM risk summary:", err instanceof Error ? err.message : err);
    }
    // For companies whose authoritative finding source is CrowdStrike Spotlight,
    // the in-memory store count reflects stale scan imports. Replace it with the
    // live non-suppressed instance total from the latest completed Spotlight summary.
    try {
      const db = applicationDatabase();
      if (db) {
        const spotlightCounts = await getSpotlightOpenFindingsByCompany(db);
        for (const company of companies) {
          const count = spotlightCounts.get(company.id);
          if (count != null) company.openFindings = count;
        }
      }
    } catch (err) {
      console.error("[companies] could not load Spotlight open findings:", err instanceof Error ? err.message : err);
    }
  }
  if (new URL(request.url).searchParams.get("metric") === "unique-cves") {
    await attachCompanyCveCounts(companies);
  }
  return NextResponse.json({ companies });
}

async function POSTHandler(request: Request) {
  await ensureHydrated();
  let body: {
    name?: string;
    industry?: string;
    contactName?: string;
    contactEmail?: string;
  };
  try {
    body = await request.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body." }, { status: 400 });
  }
  const fieldError = stringFieldError(body, ["name", "industry", "contactName", "contactEmail"]);
  if (fieldError) return NextResponse.json({ error: fieldError }, { status: 400 });
  const result = createCompany({
    name: body.name ?? "",
    industry: body.industry,
    contactName: body.contactName,
    contactEmail: body.contactEmail,
    // A human typed this exact name and submitted the form -- unlike a
    // sync's auto-create, that's real signal of intent, so a near-duplicate
    // warning doesn't apply here (see createCompany in lib/store.ts).
    allowNearDuplicate: true,
  });
  if ("error" in result) {
    return NextResponse.json({ error: result.error }, { status: 400 });
  }
  return NextResponse.json({ company: result }, { status: 201 });
}

export const POST = withDurablePlatformMutation(POSTHandler);
