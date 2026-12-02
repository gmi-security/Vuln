export type Severity = "Critical" | "High" | "Medium" | "Low" | "Info";

// Scheduler knobs: in-process auto-sync + post-sync alerting + monthly
// customer report emails. All default OFF except alerts so nothing surprises
// an existing deployment.
export type ScheduleSettings = {
  autoSyncEnabled: boolean;
  autoSyncIntervalHours: number; // 1-168
  alertsEnabled: boolean;
  monthlyReportsEnabled: boolean;
};

// Days-to-remediate SLA per severity. Info findings carry no SLA clock.
export type SlaSeverity = Exclude<Severity, "Info">;
export type SlaSettings = Record<SlaSeverity, number>;

export type AppSettings = {
  // When on, discovering a known-but-unscanned asset (via the coverage diff or
  // a Tidal sync) automatically launches a scan for it.
  autoScanNewAssets: boolean;
  schedule: ScheduleSettings;
  sla: SlaSettings;
};

export type CvssVersion = "v2" | "v3";

export type ScanStatus =
  | "Queued"
  | "Running"
  | "Paused"
  | "Completed"
  | "Stopped"
  | "Failed";

export type FindingStatus =
  | "Open"
  | "In Remediation"
  | "Risk Accepted"
  | "False Positive"
  | "Resolved";

export type Company = {
  id: string;
  name: string;
  // "internal" = our own organization (GMI scans its own assets);
  // "client" = an external customer we scan on their behalf.
  kind: "internal" | "client";
  industry: string;
  contactName: string;
  contactEmail: string;
  createdAt: string;
  // When the last customer report email was sent (ISO). Absent until the
  // first send — old snapshots hydrate without it.
  lastReportSentAt?: string;
  // derived rollups
  folderCount: number;
  scanCount: number;
  activeScans: number;
  openFindings: number; // open vulnerability-scan findings (CVE-based)
  exposureFindings: number; // open OSINT / attack-surface exposures
  uniqueOpenCves?: number | null;
  spotlightCompletedAt?: string;
  criticalOpen: number;
  exposureScore: number;
  // Asset-inventory coverage. inventoryAssets is how many inventory assets
  // this customer has (0 = not in Tidal / no inventory). inventoryCoverage is
  // the % of open findings whose environment context comes from the inventory
  // rather than being inferred from the hostname (-1 when there are none).
  inventoryAssets: number;
  inventoryCoverage: number;
  // Composite security-posture score (0-100, higher = worse) and its band.
  compositeScore: number;
  compositeBand: "Low" | "Guarded" | "Elevated" | "High" | "Critical";
  // Risk-Based Vulnerability Management figures (lib/risk-scoring-store.ts's
  // finding_risk table) -- undefined when that pipeline has never scored
  // this company (no Spotlight data, or RBVM not configured), not 0.
  swath1Open?: number;
  totalOpenRisk?: number;
  // True for demo/test companies — shown in the console but excluded from
  // production reporting and GRC push.
  isDemo: boolean;
};

export type CompositeScore = {
  score: number;
  band: "Low" | "Guarded" | "Elevated" | "High" | "Critical";
  components: {
    // each 0-100, higher = worse, with the weight it contributes
    exposure: number;
    kevPressure: number;
    slaBreach: number;
    coverageGap: number;
  };
};

export type Folder = {
  id: string;
  companyId: string;
  name: string;
  createdAt: string;
  scanCount: number;
};

export type AssetExposure = "Internet-facing" | "Internal" | "Isolated";
export type AssetCriticality = "Crown Jewel" | "High" | "Normal" | "Low";
export type AssetSource =
  | "defender"
  | "tidal"
  | "intune"
  | "crowdstrike"
  | "automate"
  | "nmap"
  | "manual"
  | "inferred";

// An open port/service observed on an asset (from an Nmap discovery scan).
export type OpenPort = {
  port: number;
  protocol: string; // tcp / udp
  service: string; // e.g. https, rdp, ssh
  product: string; // banner product, when known
  version: string; // banner version, when known
};

// An asset in the inventory (sourced from Tidal.io, or entered manually).
// This is the authoritative environmental context for real-risk scoring.
export type InventoryAsset = {
  id: string;
  identifier: string; // primary hostname/ip that findings reference
  hostname: string;
  ipAddresses: string[];
  companyId: string;
  companyName: string;
  exposure: AssetExposure;
  criticality: AssetCriticality;
  os: string;
  owner: string;
  tags: string[];
  source: AssetSource;
  defenderDeviceId?: string; // Customer-scoped stable Defender identity
  externalId: string; // Tidal asset id, when sourced from Tidal
  lastSynced: string;
  openFindings: number; // derived
  // Ground-truth open ports/services from the most recent Nmap discovery scan,
  // when one has run against this asset. Empty/absent until then.
  openPorts?: OpenPort[];
  // The CrowdStrike view of a host whose canonical inventory record is Automate.
  crowdstrikeObservation?: {
    assetId?: string;
    externalId: string;
    identifier: string;
    hostname: string;
    ipAddresses: string[];
    os: string;
    owner: string;
    tags: string[];
    exposure: AssetExposure;
    criticality: AssetCriticality;
    lastSynced: string;
  };
};

export type ConnectorId =
  | "nessus"
  | "vulners"
  | "crowdstrike"
  | "defender"
  | "qualys"
  | "spiderfoot"
  | "artemis"
  | "burp"
  | "nmap"
  | "zap";

export type ConnectorStatus =
  | "Connected"
  | "Demo Mode"
  | "Not Configured"
  | "CSV Upload"
  | "Planned"
  | "Error";

export type Connector = {
  id: ConnectorId;
  name: string;
  vendor: string;
  kind: string;
  description: string;
  status: ConnectorStatus;
  capabilities: string[];
  envVars: string[];
  configured: boolean;
  docsUrl: string;
};

export type ScanProfile = {
  id: string;
  label: string;
  description: string;
};

export type Scan = {
  id: string;
  name: string;
  companyId: string;
  companyName: string;
  folderId: string;
  folderName: string;
  connector: ConnectorId;
  profile: string;
  targets: string[];
  status: ScanStatus;
  progress: number;
  createdAt: string;
  startedAt: string | null;
  completedAt: string | null;
  findingsCount: number;
  severityCounts: Record<Severity, number>;
  hostsScanned: number;
  requestedBy: string;
  error?: string;
  // Every host this scan actually covered -- hostname plus every alias
  // (FQDN/IP) Nessus reported for it -- whether or not it currently has a
  // finding. Absent on scans recorded before this field existed, and on
  // every connector but Nessus. See nessusBridgeTargetsForCompany in
  // lib/store.ts, the only reader: deriving bridge targets from Finding.asset
  // alone misses every host Nessus scanned clean.
  scannedHostAliases?: string[];
};

export type Finding = {
  id: string;
  scanId: string;
  companyId: string;
  companyName: string;
  connector: ConnectorId;
  // Every connector that has independently reported this exact vulnerability
  // (same CVE, same asset) — populated once a second scanner corroborates it;
  // absent/one entry means only `connector` has ever seen it.
  seenBy?: ConnectorId[];
  // Latest presence per recurring Nessus scan; a discovery policy cannot clear another policy's evidence.
  nessusObservations?: Record<string, { observedAt: string; present: boolean }>;
  // Stable Defender source ownership survives correlation and restarts.
  defender?: { deviceId: string; hostname: string; runId: string; observedAt: string; active: boolean; cvss: number | null; remediation: string; otherRemediation?: string };
  // Sources that enriched this finding without independently reporting it.
  enrichments?: { source: "vulners"; observedAt: string }[];
  cve: string;
  title: string;
  severity: Severity;
  cvss: number; // primary score (CVSS v3 when available, else v2)
  cvssV2: number; // 0 when the source has no v2 score
  cvssV3: number; // 0 when the source has no v3 score
  vpr: number; // Tenable Vulnerability Priority Rating (0-10), 0 when absent
  epss: number;
  asset: string;
  port: string;
  category: string;
  description: string;
  remediation: string;
  status: FindingStatus;
  assignee: string | null;
  firstSeen: string;
  lastSeen: string;
  resolvedAt: string | null;
  exploitAvailable: boolean;
  // Threat intel
  // Every CVE the source maps to (a scanner plugin often covers several). The
  // primary `cve` above is KEV-preferred; enrichment re-checks the full set.
  cves?: string[];
  kev: boolean; // CISA Known Exploited Vulnerability (exploited in the wild)
  ransomware: boolean; // KEV flagged as used in ransomware campaigns

  // Environmental context (from the affected asset)
  assetExposure: "Internet-facing" | "Internal" | "Isolated";
  assetCriticality: "Crown Jewel" | "High" | "Normal" | "Low";
  // Where the environmental context came from: the asset inventory (Tidal /
  // manual) or hostname-inferred heuristics.
  assetSource: AssetSource;
  // Composite real-risk score (0-100) and its priority band
  realRisk: number;
  riskPriority: "Critical" | "High" | "Medium" | "Low" | "Info";

  // SLA due date, derived on read from firstSeen + settings.sla[severity]
  // (never stored — SLA config changes reflect immediately). Null for Info.
  // `overdue` is only ever true while the finding is still open.
  dueAt?: string | null;
  overdue?: boolean;

  // Set when an active compensating control matched this finding and
  // reduced its real-risk score — the pre-reduction score plus which
  // control did it, so the UI can show why the number is lower than
  // CVSS/KEV/exposure alone would suggest.
  compensatingControl?: { id: string; title: string; effectivenessPct: number; scoreBeforeControl: number } | null;

  // Set once an SLA-breach alert has been sent for this finding, so the
  // daily scheduler check never pages ops twice for the same breach. Absent
  // for findings that have never crossed the alert threshold.
  slaBreachAlertedAt?: string;
};

export type CompensatingControlStatus = "Active" | "Expired" | "Under Review";

// A documented mitigation that reduces a finding's real-risk score without
// closing the underlying vulnerability — the standard PCI DSS concept,
// generalized to every compliance framework this console scores against.
// Scoped to one customer; matches findings by CVE and/or asset (a control
// with neither set applies to every open finding for that customer).
export type CompensatingControl = {
  id: string;
  companyId: string;
  companyName: string;
  title: string;
  description: string;
  cveMatch: string | null; // exact CVE, e.g. "CVE-2023-44487"
  assetMatch: string | null; // substring match against the finding's asset field
  effectivenessPct: number; // 0-100, how much this reduces the real-risk score
  status: CompensatingControlStatus;
  evidence: string;
  reviewBy: string | null; // ISO date this control needs re-validation
  createdAt: string;
  createdBy: string;
  updatedAt: string;
};

export type ComplianceStatus = "Pass" | "Fail" | "At Risk" | "Info";

export type ComplianceRequirement = {
  id: string; // e.g. "11.3.2"
  title: string;
  status: ComplianceStatus;
  detail: string;
  failing: number;
};

export type CompliancePosture = {
  framework: string; // "PCI DSS 4.0"
  companyId: string;
  companyName: string;
  overall: ComplianceStatus;
  score: number; // 0-100 compliance score
  asvPass: boolean;
  failingFindings: number; // CVSS >= 4.0 on internet-facing assets
  lastScanDaysAgo: number | null;
  requirements: ComplianceRequirement[];
  summary: {
    externalFailing: number;
    internalHighCrit: number;
    slaBreaches: number;
    openTotal: number;
  };
};

export type ComplianceResult = {
  framework: string;
  aggregate: {
    companies: number;
    passing: number;
    failing: number;
    avgScore: number;
    asvFailingCompanies: number;
  };
  companies: CompliancePosture[];
};

export type AttackHop = {
  asset: string;
  exposure: string;
  criticality: string;
  role: "entry" | "pivot" | "target";
  cve: string | null;
  title: string | null;
  realRisk: number;
  kev: boolean;
  // How the attacker reaches THIS hop from the previous one (null on the entry).
  via: string | null;
  // Reachable on the network but with no known open finding to exploit — the
  // hop is a movement step, not a confirmed compromise.
  reachableOnly: boolean;
};

export type AttackEntry = {
  id: string;
  asset: string;
  companyId: string;
  companyName: string;
  exposure: string;
  criticality: string;
  entryScore: number; // ease of initial compromise, 0-100
  kev: boolean;
  exploitable: boolean;
  reachable: number;
  crownJewelsReached: number;
  blastScore: number; // 0-100
  path: AttackHop[];
  hops: number; // number of moves in the chain (path length - 1)
  targetAsset: string | null;
  targetCriticality: string | null;
};

export type AttackPathResult = {
  summary: {
    entryPoints: number;
    crownJewelsAtRisk: number;
    maxBlast: number;
  };
  entries: AttackEntry[];
};

export type QuantifyMetrics = {
  totalOpen: number;
  severityCounts: Record<Severity, number>;
  avgCvss: number;
  exposureScore: number;
  exploitableOpen: number;
  slaBuckets: { label: string; count: number; breach: boolean }[];
  assetRisk: { asset: string; score: number; open: number; worst: Severity }[];
  connectorCounts: { connector: ConnectorId; open: number }[];
  statusCounts: Record<FindingStatus, number>;
  trend: { date: string; open: number; resolved: number }[];
  meanTimeToRemediateDays: number | null;
  companyBreakdown: {
    companyId: string;
    companyName: string;
    open: number;
    critical: number;
    exposureScore: number;
  }[];
  kevOpen: number;
  composite: CompositeScore;
  riskPriorityCounts: Record<
    "Critical" | "High" | "Medium" | "Low" | "Info",
    number
  >;
  topRisks: {
    id: string;
    cve: string;
    title: string;
    asset: string;
    companyName: string;
    realRisk: number;
    riskPriority: "Critical" | "High" | "Medium" | "Low" | "Info";
    kev: boolean;
    exposure: string;
  }[];
};
