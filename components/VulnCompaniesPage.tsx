"use client";

import React, { useCallback, useState } from "react";
import { useBrowserPolling } from "@/lib/useBrowserPolling";
import Link from "next/link";
import { Building2, FolderKanban, Plus, Radar, RefreshCw, ShieldAlert, X } from "lucide-react";
import { IconAlertTriangle, IconBug } from "@tabler/icons-react";
import VulnShell from "@/components/VulnShell";
import RiskGauge from "@/components/RiskGauge";
import {
  PanelCard,
  Pill,
  ghostButtonClass,
  inputClass,
  primaryButtonClass,
} from "@/components/ui";
import { compositeBandClass, compositeColor } from "@/lib/format";
import type { Company } from "@/lib/types";

export default function VulnCompaniesPage() {
  const [companies, setCompanies] = useState<Company[]>([]);
  const [showNew, setShowNew] = useState(false);
  const [name, setName] = useState("");
  const [industry, setIndustry] = useState("");
  const [contactName, setContactName] = useState("");
  const [contactEmail, setContactEmail] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const read = useCallback(async (signal: AbortSignal) => {
    try {
      const res = await fetch("/api/companies?metric=unique-cves", { cache: "no-store", signal });
      if (!res.ok) return;
      const json = await res.json();
      if (!signal.aborted) setCompanies(json.companies ?? []);
    } catch {
      // keep last snapshot
    }
  }, []);

  const load = useBrowserPolling(read, 5000);

  async function submit(event: React.FormEvent) {
    event.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      const res = await fetch("/api/companies", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ name, industry, contactName, contactEmail }),
      });
      const json = await res.json();
      if (!res.ok) {
        setError(json.error ?? "Failed to add company.");
        return;
      }
      setShowNew(false);
      setName("");
      setIndustry("");
      setContactName("");
      setContactEmail("");
      await load();
    } catch {
      setError("Failed to reach the API.");
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <VulnShell
      eyebrow="Companies"
      title="Companies"
      subtitle="GMI (our own organization) plus the external clients we scan. Each company groups its scans into folders and rolls up its own open findings and exposure."
      actions={
        <>
          {/* Sync/import triggers now live only on Connectors (/connectors) --
              this page used to duplicate the same import-API calls in a
              stripped-down dropdown with no health check or progress feedback. */}
          <Link href="/connectors" className={ghostButtonClass}>
            <RefreshCw size={16} className="text-zinc-400" />
            Sync data
          </Link>
          <button onClick={() => setShowNew(true)} className={primaryButtonClass}>
            <Plus size={16} />
            Add company
          </button>
        </>
      }
    >
      {companies.length === 0 ? (
        <PanelCard eyebrow="Companies">
          <div className="px-5 py-12 text-center text-sm text-zinc-500">
            No companies yet — add one, or import your Nessus folders.
          </div>
        </PanelCard>
      ) : (
        <div className="grid gap-5 xl:grid-cols-2">
          {companies.map((company) => {
            const bandColor = compositeColor(company.compositeScore);
            return (
            <Link key={company.id} href={`/companies/${company.id}`}>
              <section
                className="relative h-full overflow-hidden rounded-[30px] border border-[rgba(179,14,20,0.16)] bg-[#050505] p-5 shadow-[0_20px_80px_rgba(0,0,0,0.34)] transition hover:border-[rgba(179,14,20,0.35)] hover:bg-[#070707]"
              >
                <div
                  className="absolute inset-y-0 left-0 w-1"
                  style={{ background: bandColor, boxShadow: `0 0 12px ${bandColor}88` }}
                />
                <div className="flex items-start justify-between gap-4">
                  <div className="flex items-center gap-4">
                    <div className="flex h-14 w-14 items-center justify-center rounded-full border border-[rgba(179,14,20,0.22)] bg-[rgba(179,14,20,0.08)] text-[#b30e14]">
                      <Building2 size={26} />
                    </div>
                    <div>
                      <div className="flex items-center gap-2">
                        <h2 className="text-xl font-semibold text-white">
                          {company.name}
                        </h2>
                        {company.kind === "internal" ? (
                          <span className="rounded-full border border-[rgba(179,14,20,0.45)] bg-[rgba(179,14,20,0.14)] px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-[#ff4d57]">
                            Our org
                          </span>
                        ) : null}
                        {company.isDemo ? (
                          <span
                            title="Demo/test data — excluded from reporting and GRC"
                            className="rounded-full border border-sky-900/60 bg-[rgba(59,130,246,0.12)] px-2.5 py-0.5 text-[10px] font-semibold uppercase tracking-[0.16em] text-sky-300"
                          >
                            Demo
                          </span>
                        ) : null}
                      </div>
                      <div className="mt-1 text-sm text-zinc-500">
                        {company.industry || "—"}
                      </div>
                    </div>
                  </div>
                  <div
                    className="flex flex-col items-center"
                    title="Legacy posture score (0-100): severity mix, KEV pressure, SLA breaches, and scan coverage blended into one number. Separate from the RBVM Tier figures below."
                  >
                    <RiskGauge
                      score={company.compositeScore}
                      color={bandColor}
                      size={84}
                      critical={company.compositeScore >= 80}
                    />
                    <Pill className={`${compositeBandClass[company.compositeBand]} mt-1`}>
                      {company.compositeBand}
                    </Pill>
                  </div>
                </div>

                <div className={`mt-5 grid gap-3 ${company.swath1Open != null ? "grid-cols-5" : "grid-cols-4"}`}>
                  <Stat
                    icon={<IconBug size={18} />}
                    value={company.uniqueOpenCves?.toLocaleString() ?? "\u2014"}
                    label="Unique open CVEs"
                    title={company.uniqueOpenCves == null ? "Current unique count unavailable." :
                      "Each open CVE counts once across devices and scanners." + (company.spotlightCompletedAt ?
                      " Spotlight import: " + new Date(company.spotlightCompletedAt).toLocaleString() : "")}
                  />
                  <Stat
                    icon={<IconAlertTriangle size={18} />}
                    value={company.criticalOpen}
                    label="Critical findings"
                  />
                  {company.swath1Open != null ? (
                    <Stat
                      icon={<ShieldAlert size={18} />}
                      value={company.swath1Open}
                      label="RBVM Tier 1"
                      title="Risk-Based Vulnerability Management: findings tiered Immediate (Tier 1) by the separate RBVM scoring engine -- not the composite score above, and not the same count as Critical."
                    />
                  ) : null}
                  <Stat
                    icon={<Radar size={18} />}
                    value={company.exposureFindings}
                    label="Exposure"
                  />
                  <Stat
                    icon={<FolderKanban size={18} />}
                    value={company.scanCount}
                    label="Scans"
                  />
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-2">
                  {company.activeScans > 0 ? (
                    <div className="inline-flex items-center gap-2 rounded-full border border-[rgba(179,14,20,0.40)] bg-[rgba(179,14,20,0.10)] px-3 py-1 text-xs text-[#ff4d57]">
                      <span className="h-1.5 w-1.5 animate-pulse rounded-full bg-[#ff4d57]" />
                      {company.activeScans} active scan
                      {company.activeScans === 1 ? "" : "s"}
                    </div>
                  ) : null}
                  {company.inventoryAssets > 0 ? (
                    <div className="inline-flex items-center gap-2 rounded-full border border-sky-900/60 bg-[rgba(74,163,255,0.10)] px-3 py-1 text-xs text-sky-300">
                      Inventory: {company.inventoryAssets} asset
                      {company.inventoryAssets === 1 ? "" : "s"}
                      {company.inventoryCoverage >= 0
                        ? ` · ${company.inventoryCoverage}% coverage`
                        : ""}
                    </div>
                  ) : (
                    <div className="inline-flex items-center gap-2 rounded-full border border-zinc-800 bg-zinc-900 px-3 py-1 text-xs text-zinc-500">
                      Not in Tidal · context inferred
                    </div>
                  )}
                </div>
              </section>
            </Link>
            );
          })}
        </div>
      )}

      {showNew ? (
        <div className="fixed inset-0 z-40 flex items-center justify-center bg-black/70 p-6 backdrop-blur-sm">
          <div className="w-full max-w-lg rounded-[30px] border border-[rgba(179,14,20,0.25)] bg-[#070707] p-6 shadow-[0_30px_120px_rgba(0,0,0,0.6)]">
            <div className="mb-5 flex items-start justify-between gap-4">
              <div>
                <div className="text-[13px] uppercase tracking-[0.34em] text-[#b30e14]">
                  New company
                </div>
                <h2 className="mt-2 text-2xl font-semibold text-white">
                  Add a client company
                </h2>
              </div>
              <button
                onClick={() => setShowNew(false)}
                className="rounded-xl border border-zinc-800 bg-[#0b0b0b] p-2 text-zinc-400 transition hover:bg-zinc-900 hover:text-white"
                aria-label="Close"
              >
                <X size={16} />
              </button>
            </div>

            <form onSubmit={submit} className="space-y-4">
              <Field label="Company name">
                <input
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="e.g. Northwind Retail"
                  className={inputClass}
                />
              </Field>
              <Field label="Industry">
                <input
                  value={industry}
                  onChange={(e) => setIndustry(e.target.value)}
                  placeholder="e.g. Healthcare"
                  className={inputClass}
                />
              </Field>
              <div className="grid gap-4 sm:grid-cols-2">
                <Field label="Primary contact">
                  <input
                    value={contactName}
                    onChange={(e) => setContactName(e.target.value)}
                    placeholder="Full name"
                    className={inputClass}
                  />
                </Field>
                <Field label="Contact email">
                  <input
                    value={contactEmail}
                    onChange={(e) => setContactEmail(e.target.value)}
                    placeholder="name@company.com"
                    className={inputClass}
                  />
                </Field>
              </div>

              {error ? (
                <div className="rounded-2xl border border-[rgba(179,14,20,0.45)] bg-[rgba(179,14,20,0.10)] px-4 py-3 text-sm text-[#ff4d57]">
                  {error}
                </div>
              ) : null}

              <div className="flex justify-end gap-3 pt-2">
                <button
                  type="button"
                  onClick={() => setShowNew(false)}
                  className={ghostButtonClass}
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={submitting}
                  className={`${primaryButtonClass} disabled:opacity-50`}
                >
                  {submitting ? "Adding..." : "Add company"}
                </button>
              </div>
            </form>
          </div>
        </div>
      ) : null}
    </VulnShell>
  );
}

function Stat({
  icon,
  value,
  label,
  title,
}: {
  icon: React.ReactNode;
  value: React.ReactNode;
  label: string;
  title?: string;
}) {
  return (
    <div className="rounded-2xl border border-zinc-900 bg-[#090909] p-3 text-center" title={title}>
      <div className="mx-auto mb-2 flex h-8 w-8 items-center justify-center rounded-full border border-[rgba(179,14,20,0.20)] bg-[rgba(179,14,20,0.06)] text-[#b30e14]">
        {icon}
      </div>
      <div className="text-xl font-semibold text-white">{value}</div>
      <div className="text-[11px] uppercase tracking-[0.16em] text-zinc-500">
        {label}
      </div>
    </div>
  );
}

function Field({
  label,
  children,
}: {
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label className="mb-2 block text-xs uppercase tracking-[0.2em] text-zinc-500">
        {label}
      </label>
      {children}
    </div>
  );
}
