# VULN controller infrastructure integration and implementation plan

> **For implementers:** Use the Superpowers executing-plans workflow task-by-task; use independently reviewed changes and the checkboxes below to track evidence. This document is a proposal, not an installed controller, live host inventory, migration approval, or permission to deploy.

**Goal:** Implement one operator-controlled lifecycle for the existing VULN application, with independently verifiable release evidence, a single authoritative writer, safe handling of jobs and durable data, and recoverable activation.

**Architecture:** A non-root validation pipeline produces versioned, GitHub-bound evidence. A separately reviewed and installed privileged controller verifies that evidence, builds and seals a release without production secrets, then delegates only narrowly scoped lifecycle operations to an inventory-verified host adapter. VULN's existing runtime remains the application process supervisor; the controller coordinates it without bypassing its writer and worker contracts.

**Tech stack:** Existing Next.js/Node application and worker builds, PostgreSQL, GitHub Actions, Linux service management as actually inventoried, and a small independently installed privileged controller. Implementation language, host identities, approved service manager and paths are decisions made in Task 1, not claims about the live host.

**Companion design:** [Unified deployment plan](unified-deployment-plan.md); [documentation overhaul](documentation-overhaul-plan.md). Reference implementation: [ABYSS controller](https://github.com/gmi-security/ABYSS/tree/ea9588c606b65f3e67a8e43b70f2addc2999b6c7/ops), not a drop-in package or permission policy.

## Global constraints

- Preserve the existing VULN application, authentication, customer boundaries, source assignments, secrets, tickets and findings. Do not use ABYSS-specific accounts, paths, policy, acceptance expiry, OpenCTI grant, database or service name in VULN without a separately documented VULN requirement.
- Current authoritative runtime/hosting, source SHA, process ownership, migration state and external jobs are **unverified** until Task 1 evidence. A GitHub merge or checked-in config is not evidence of deployment.
- No production changes, automatic migrations, data repair, direct scanner calls, ticket submissions, blanket process restarts or uncontrolled job activation are authorized by this plan. Use disposable credentials/data and blocked egress for tests.
- Existing terminal art in `docs/assets/branding/` is canonical. Bundle its exact bytes; plain and JSON output remain legible and JSON stdout remains parseable.
- No force/yes option or self-upgrade of privileged code. Preserve safe stop and conditional rollback without GitHub availability. No schema or physical database rollback is implied.
- Do not call a running instance ready solely because it serves HTTP or PostgreSQL responds. A production profile must explicitly require persistent storage, hydrated reads, healthy durable writes, correct release and a single writer.
- Preserve the existing scanner safety and AppSec workflows; evidence requirements must accommodate their event and path filters. Never relabel a skipped, expired, conditional or failed run as complete.

## Current integration map

| Surface | Checked-in evidence | Controller requirement |
| --- | --- | --- |
| Main application | [scripts/start-app.mjs](../scripts/start-app.mjs) uses normal Next start unless `VULN_RUNTIME_SPLIT=true`; split mode requires Linux, production and SQL store and supervises web, worker and optional auxiliary workers. | Start the reviewed application entry point using the actual approved runtime profile. Do not independently start another writer or bypass the supervisor. Validate nested process ownership and exit, not just parent PID. |
| Boot and scheduling | [instrumentation.ts](../instrumentation.ts) starts hydration asynchronously; non-web runtime starts staggered schedulers, some capable of initiating work. A general scheduler flag alone does not prove every job is stopped. | Inventory each job and owner, including cron/systemd, external orchestrators and provider-side work. Implement an explicit inhibit/drain/reconcile protocol; verify it with real ownership and checkpoint evidence. |
| Health | [app/api/health/route.ts](../app/api/health/route.ts) exposes anonymous readiness booleans. Its read logic can report ready when persistence is disabled; the web write result reflects worker health. Detailed fields are session-gated. | For a persistent deployment explicitly require `persistence.enabled`, DB reachable, `readReady`, `writeReady` and unblocked persistence. Add an authenticated/local protected release identity contract. Verify process PID, owner, cwd and sealed artifact independently. |
| Data and recovery | [storage recovery](operations/storage-recovery.md), [platform cutover](platform-store-cutover.md), [schema inventory](db-migration-inventory.md). SQL and in-memory state may diverge while publication is blocked or pending. | Observe authority, epoch/revision and pending writes. Preserve non-replayable RAM and stop before activation if drain cannot be proven. Treat prior artifacts and schema as a compatibility pair; a Git reset cannot reverse durable writes. |
| Reporting and summary workers | `package.json` has separate worker builds. [Reporting worker](customer-reporting-worker.md) and [Spotlight summary worker](spotlight-summary-worker.md) have own enablement, allowlists, advisory locks, leases and environment handling; docs include historical deployment status. | Build both artifacts, determine whether each is disabled, independently managed or managed by split runtime, then verify one intended owner and valid checkpoints/leases. Do not infer active production configuration from documentation. |
| External scans and tickets | [external scan admission](external-scan-admission.md), [controlled dispatch](external-scan-controlled-dispatch.md), [reconciliation](external-scan-reconciliation.md), [ticket guidance](connectwise-patch-tickets.md). | Inventory active reservations, external scanner state and ticket jobs; do not replay uncertain actions. Reconcile against authoritative remote and durable local state before resuming the relevant dispatch. |
| CI and security | [scanner reservation workflow](../.github/workflows/external-scan-reservation-safety.yml) is PR path-filtered and manually runnable; [Trivy gate](../.github/workflows/trivy-gate.yml) runs for PR, merge group or manual dispatch, with separate reporting and blocking scan steps. | Decide and implement how the exact candidate receives verifiable coverage for each required gate. A PR-only or path-filtered absent check is not automatically a passing main-commit gate. Optional SARIF/dashboard reporting is not the blocking scan. |
| Historical hosting | [.do/app.yaml](../.do/app.yaml), [.do/staging.yaml](../.do/staging.yaml) and older rollout docs are checked-in references, not an inventory of active services. | Determine live App Platform/droplet/scheduled deployments and disable competing writers only under a separate reviewed cutover. |
| Separate ecosystem | [VulnV2](https://github.com/gmi-security/VulnV2) and [gmi-mcp](https://github.com/gmi-security/gmi-mcp) contain a separate dashboard and backend integration infrastructure. The former has its own SSH deployment workflow; MCP has scripts, database objects and external services. | Initial controller scope is the `gmi-security/Vuln` app and explicitly inventoried VULN-owned workers. Observe dependencies needed for readiness; do not restart, deploy, reconfigure or migrate V2, MCP, scanners or their database schemas. Coordinated cross-repository deployment needs its own manifest, compatibility contracts and authorization. |

## Proposed lifecycle and data contracts

The commands `sudo vuln status|preflight|diagnose|deploy|rollback|stop` are proposals and must not be documented as installed until verified. `status` and `diagnose` do not start a daemon, mutate app data, or repair configuration; any protected operation-report writes and locking must be disclosed. Machine-readable output uses one JSON document on stdout; progress goes to stderr. `stop` withdraws only inventoried VULN-owned processes and reports if any writer or external work remains. `rollback` requires explicit `ROLLBACK` and is conditional; it may stop a candidate before discovering that the old release is ineligible.

For `deploy`, resolve trusted main, present candidate and current SHA, target, verified checks and artifact identities, runtime mode, data authority, scheduler/worker scope, and rollback eligibility; request one time-bounded `DEPLOY` confirmation. Recheck main, evidence, host edge/configuration, and owner inventory after confirmation and immediately before activation. A changed, missing or expired proof requires a fresh proposal, not an override. CI source ancestry/tree equivalence is acceptable only after explicitly implementing and testing that policy; prefer exact merged-main evidence.

The persisted journal must atomically record operation ID, candidate and previous release IDs and SHAs, phase, proof digest, reviewed configuration fingerprint, data-authority observation, drain state, activation-attempted marker, health result and operator/timestamps. Do not record tokens, customer payloads, raw database URLs or provider response bodies. The lock must cover approval through publication or recovery. Before activation record pending state; after a crash inspect actual process and writer identities plus the journal. An indeterminate external scan/ticket action stays indeterminate until reconciled. Do not issue it again merely to finish a deployment.

1. **Preflight:** Verify installed controller integrity, operator authorization, protected paths, clean trusted source, eligible prior artifact, resource headroom for build *and* hydration, existing edge fingerprint, runtime/database schema compatibility, effective non-secret flags, job owners, and non-stale CI proof.
2. **Build and seal:** From a root-attested immutable source snapshot, perform locked install, required security checks, web build and both worker builds in a restricted build identity. Build with synthetic values and no production secrets; prohibit outbound connector traffic. Independently verify and seal paths, file types, hardlinks/symlinks, ownership, hashes and provenance before use.
3. **Freeze and drain:** Explicitly inhibit new mutations and each relevant scheduler/dispatcher; drain requests, publishers, imports and lease owners. Verify durable checkpoints, epoch/revision, active scanner and ticket work, and exit of every old writer. If blocked, uncertain or holding uncommitted RAM, preserve it and stop; do not kill/restart it to make the gate pass.
4. **Activate:** Record the activation attempt before a scoped restart/switch, hand approved configuration to the existing VULN entry point using protected host mechanisms, and prevent the new writer from running before the old one is proven gone. New external side effects stay inhibited through readiness and reconciliation.
5. **Verify and resume:** Require persistent healthy reads/writes, protected exact SHA, correct process tree/owner/cwd and single writer; verify enabled worker ownership and a non-mutating tenant-authorized read plus anonymous/unauthorized denial. Resume only previously approved jobs, in a controlled order; verify no duplicate ownership and reconcile in-flight external operations before admitting new work. Commit the release record only after these checks.
6. **Recover:** Before activation, failures leave the existing release serving unless it was intentionally put into maintenance. After activation, withdraw the candidate and restore a known compatible artifact only after both writer exit and current schema/data compatibility are proved. Otherwise remain safely stopped or in maintenance with an actionable reason. Preserve the journal and any RAM evidence; never automatically restore a database or replay external mutations. SIGKILL/power loss requires journal reconciliation.

The precise way to freeze user writes and inhibit each scheduler does **not** yet exist as a demonstrated uniform contract. Implement and test it before claiming deploy is safe. A general environment flag, PM2 stop, elapsed time, generic health check, advisory lock alone, or an operator-supplied `writers-stopped` assertion is insufficient proof.

## Required evidence and review focus

CI produces a versioned report binding repository identity, workflow and job IDs, exact source SHA/tree, lockfile digest, run ID/attempt, stage manifest/digest, start/end times, coverage totals and an artifact digest obtained from the trusted platform. Required stages must have explicit profile, success and nonzero test counts where relevant; only the complete Linux CI profile authorizes a proposal. Failure artifacts may be published but cannot authorize. The installed verifier must validate trusted GitHub API responses and artifact contents independently; avoid downloading executable release binaries as proof. Define retention, allowed runner trust and exact gate selection in Task 2.

Five high-risk conditions must be covered in the owning tasks:
1. Healthy HTTP with persistence disabled or blocked: reject persistent production readiness (Task 4).
2. Old writer, in-flight import, or unresolved external scan/ticket action: do not activate a second writer or replay the action (Tasks 3–5).
3. A green PR check from a different tree, stale attempt, missing artifact, filtered-out scanner workflow, or optional SARIF failure: accept only the specifically required proven gate (Task 2).
4. Interrupted activation or incompatible prior artifact/schema: no blind rollback or data restore; leave journaled safe state (Tasks 3 and 5).
5. A privileged controller bundle, config, symlink/hardlink or artifact changed after review: reject before execution/activation (Task 3).

## Delivery tasks

### Task 1 — Inventory and authority decision

**Files:** Update this plan and [documentation overhaul plan](documentation-overhaul-plan.md); create a sanitized inventory record under `docs/evidence/` only after reviewing its contents for public-repository sensitivity.

**Consumes:** Authorized read-only host, GitHub and deployment-provider evidence; existing repo sources. **Produces:** Reviewed inventory of authoritative source/host/process identities, runtime mode and configuration *names*, writers and worker owners, every scheduler and external dependency, database authority/schema generation, currently deployed artifacts and active competing release paths. Record observation time and unknowns; preserve secrets, customer/target data and host-specific private output outside Git.

- [ ] Collect and reconcile the inventory without starting services, fetching credentials into logs or modifying host/provider state. Include App Platform, cron/systemd, PM2 managers, external n8n/provider jobs and V2/MCP dependencies if present; mark absent only when actually checked.
- [ ] Inventory tracked test files, CI event/path filters, tool versions, effective feature flags and migrations; identify tests requiring PostgreSQL, browser, privileged Linux or isolated network fixtures.
- [ ] Record approved host adapter, service/worker ownership and explicit freeze/drain proof for each job. If no safe freeze or recovery method exists, identify the implementation change needed; this is a rollout blocker, not a manual checkbox.
- [ ] Reviewer checks inventory against observed process tree, durable job state, provider-side operations and competing writers. Outcome: evidence linked with unknowns explicitly listed and no claim of current deployment based on source alone.

### Task 2 — Versioned validation and exact-source CI proof

**Files:** Create `scripts/testing/` stage registry/orchestrator and tests, `ops/validation-contract.json`, and a new application-check workflow; update `package.json` and relevant existing workflows only through reviewed changes.

**Consumes:** Task 1 test and runner inventory. **Produces:** A deterministic stage manifest and machine-readable CI report with source/run/attempt/tree/lockfile/workflow/artifact binding and mandatory gate map. Final JSON field names and verifier interface must be fixed in the implementation PR and versioned together with the controller; no claim that ABYSS protocol-2 is automatically compatible.

- [ ] Write tests asserting stage order, required nonempty test counts, explicit skips, synthetic-only connector access, and refusal of missing/partial/expired/tampered/wrong-attempt/wrong-tree evidence.
- [ ] Add a complete Linux profile for install, security, lint, types, unit, PostgreSQL, controller, docs, browser/auth/tenant isolation, web and both worker builds, built-app smoke, and final source identity. Local and host-build outputs must identify omissions and cannot substitute for full CI.
- [ ] Explicitly cover scanner-safety tests and both blocking Trivy scans for the candidate regardless of existing workflow trigger filters. Define independent gate mapping and evidence for each mandatory check. Test that optional Elastic/SARIF reporting does not alter the security gate result.
- [ ] Run all new contract tests and the complete CI profile on an isolated runner with disposable PostgreSQL and no production-connected runner access for untrusted code. Record exact run/attempt, source tree, coverage and artifacts; resolve existing failures rather than lowering policy.

### Task 3 — Trusted controller, release artifact and journal

**Files:** Create `ops/` launcher, installer, bundle inventory, verifier, host-adapter interface, release engine and terminal assets; add isolated host tests under `tests/`. Exact filenames and interfaces are fixed by the reviewed implementation PR, before code is written.

**Consumes:** Task 1 host-adapter decision and Task 2 report contract. **Produces:** Independently installed root-owned controller bundle, deterministic reviewed digest, bounded non-root build, sealed releases and atomic journal/lock; candidate application code is never imported or executed as root.

- [ ] Write tests for changed workflow/contract/bundle, mismatched source, dirty tree, malicious paths, changed symlink/hardlink/mode, concurrent deploy, and interrupted writes; each must reject before privileged execution or activation.
- [ ] Implement independent installer verification from committed bytes and external reviewed digest, strict bundle inventory, protected path/identity checks, root-owned versioned publication and separately scoped operator authorization. Keep install/upgrade distinct from deployment.
- [ ] Implement source-bound clean builds with no production credentials, independent artifact sealing and a journaled lifecycle. Preserve source snapshot and proof identity; never build in the active release.
- [ ] Rehearse installation, upgrade, safe stop, rejection cases, and lock recovery in disposable Linux fixtures. Verify terminal art exactly and JSON stdout isolation. Record observed results and exit codes.

### Task 4 — VULN runtime, health and job integration

**Files:** Extend `scripts/start-app.mjs`, `instrumentation.ts`, health/release identity routes and job modules only as required; add dedicated runtime and isolation tests; create the controller's VULN host adapter.

**Consumes:** Task 1 verified owner/freeze design and Task 3 release/journal interface. **Produces:** Observable admission freeze and drain, durable writer/worker state, explicit runtime-profile readiness and safe controlled restart with no double writer.

- [ ] Write failing tests for HTTP 200 or database ping while persistence is disabled/blocked, asynchronous incomplete hydration, stale/absent worker, wrong process identity, retained pending RAM, delayed scheduler start after freeze, duplicate job owner, and tenant/anonymous access denial.
- [ ] Implement a protected exact-release identity and explicit persistent-profile health contract. Verify process identity outside the app; do not expose tenant details or internal secrets anonymously.
- [ ] Implement/test inhibit and drain for each actual owner, including delayed timers, imports, report and summary leases and external dispatch. Ensure inhibited jobs cannot start between observation and process exit, and inventory independent jobs outside the app.
- [ ] Test normal and split runtime independently, including optional worker enabled/disabled/external ownership. Confirm builds include both worker artifacts and their required environment is securely supplied. Resume only the previously reviewed job set; verify no duplicates.
- [ ] Run targeted tests, PostgreSQL-backed integration and a synthetic built-app exercise with fake scanner/ticket endpoints. Record time budgets for build, hydration and drain measured on the rehearsal target.

### Task 5 — Recovery and failure-injection rehearsal

**Files:** Create disposable Linux/PostgreSQL integration fixtures and tests; update operational and troubleshooting docs alongside the implementation.

**Consumes:** Tasks 1–4; isolated restored/synthetic database and a known compatible prior artifact. **Produces:** A signed-off failure matrix and tested recovery procedures, including exact limits and unknowns.

- [ ] Exercise fresh deployment, normal upgrade, cancellation, concurrent deploy, failed build, disk/memory exhaustion, stale or missing CI, edge/config drift and database unavailability; assert no unsafe activation.
- [ ] Inject worker stall, pending RAM, publication failure, unexpired job lease, running scanner job and uncertain ticket outcome. Verify no automatic replay, no double writer and preservation of recoverable state.
- [ ] Inject SIGINT/SIGTERM and simulate abrupt loss before/after activation and during journal publication; require explicit reconciliation after ungraceful loss. Test expired/incompatible previous artifacts and schema drift, including a safe stopped outcome.
- [ ] Prove restoration in an isolated environment and compare representative records, configuration, report/job metadata and compatible artifacts; counts alone are not proof. Record results and unresolved failure modes without customer or credential disclosure.

### Task 6 — Documentation, controlled cutover and acceptance

**Files:** Update README, documentation index, architecture, runtime/workers, security, database, lifecycle, command, installation, failure, troubleshooting and onboarding documents defined by the [documentation overhaul](documentation-overhaul-plan.md).

**Consumes:** Verified implementation and Task 5 evidence. **Produces:** Accurate operational docs and a reviewable acceptance package; production changes occur only under the separately authorized cutover.

- [ ] Reconcile every tracked document, preserving dated incident history and distinguishing planned, implemented, tested and actually deployed behavior.
- [ ] Document operator identities, exact installed commands, protected report effects, approval, job ownership, data recovery, controller upgrade and rollback eligibility using the **observed** host configuration. Validate every example in the isolated target.
- [ ] Verify exact release CI, installed bundle digest, writer/drain proof, backup and restoration evidence, process/worker authority, scheduler reconciliation and browser access; resolve any competing deployment path in a reviewed cutover.
- [ ] Obtain the separate production cutover authorization and schedule only after the evidence is complete. Document any explicit operator waiver with its scope; a waived check is not a passed check.

## Open decisions and rollout blockers

Live topology and source state; supported Node/npm version; approved host adapter and process/service identities; runner trust and required gate/retention policy; exact schema and data-authority compatibility; freeze/drain implementation for all jobs; production resource headroom; external scan/ticket reconciliation; acceptance target, recovery proof and authorized maintenance. Cross-repository V2/MCP orchestration is outside initial scope. Revisit these after Task 1; no inference from historical incident numbers or the ABYSS host configuration.
