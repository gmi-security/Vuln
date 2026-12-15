# Unified Vuln validation and deployment — implementation plan

Status: **proposal only; not authorization to deploy**. Baseline: main commit `12386d8ffdab4a7d26242493f2fbad3518726652`. This branch is for planning and review. No workflows, runtime settings, infrastructure, credentials, schema, or application code are changed by this document.

**Implementation progress (December 15, 2026):** A partial local validation runner exists at `scripts/testing/validation.mjs`. It checks lint, types, a tracked [test-entry inventory](../ops/test-inventory.json), the inventoried unit suite, selected documentation, controller unit checks and both worker builds; it does not yet run the full database/security/browser/build matrix or produce release evidence. Its CI profile intentionally fails closed. The inventoried local unit stage last passed 1,321 tests with zero failures and ten skips; that subset does not prove a release. The versioned report assessor, authenticated GitHub evidence verifier, [read-only controller inspection commands](controller-readonly.md), bundle publication primitives and isolated transaction runner are under development. The controller is not independently installed; privileged host integration, complete CI production, activation and rollback are not implemented.

## 1. Objective and scope

Provide a single operator-controlled release lifecycle: a reproducible validation pipeline, trusted CI evidence, independently installed deployment controller, build-first activation, scoped process management, readiness checks, durable release history and safe rollback. Automate the mechanics, not production authorization. Initial rollout is manual confirmation on an isolated acceptance target; unattended deployment is a separate decision. Preserve current application behavior, login/tenant boundaries, connector configuration, scheduler authority, stored findings, reports and ticket state. Do not rename the repository or service as part of this work.

**Parallel mandatory workstream:** [complete repository documentation overhaul](documentation-overhaul-plan.md). This covers every existing document, not only deployment runbooks. Begin the audit during Phase A and update the canonical docs alongside each implementation PR; completion is a rollout gate.

**Infrastructure and implementation detail:** [VULN controller integration and implementation plan](unified-controller-infrastructure-plan.md) defines the trust model, runtime/job/data boundaries, CI evidence, task gates and failure rehearsals. It takes precedence where this overview is less specific; both remain proposals.

## 2. Repository baseline and gaps

| Existing component | Implication |
| --- | --- |
| [package.json](../package.json) | Next build and custom start script; separate summary/reporting worker builds; no unified validate/test/typecheck entry points. Establish a supported Node version and explicit validation commands. |
| [External scan reservation CI](../.github/workflows/external-scan-reservation-safety.yml) | Existing real PostgreSQL concurrency and scanner safety tests; preserve them and integrate their coverage into the complete release contract. |
| [AppSec gate](../.github/workflows/trivy-gate.yml) and [scheduled AppSec](../.github/workflows/gmi-appsec.yml) | Keep the blocking Trivy gate and reporting behavior; never alter baseline policy simply to pass a release. Establish trusted exact-source evidence for all mandatory gates. |
| [Runtime supervisor](../scripts/start-app.mjs), [runtime plan](responsive-runtime-plan.md), [instrumentation](../instrumentation.ts) | Existing optional split runtime with worker, reader and auxiliary workers. Boot can start schedulers and external activity. Do not use generic next start, cluster replicas, overlapping writers or blanket process-manager restarts. |
| [Health route](../app/api/health/route.ts) | Use readReady AND writeReady plus persistence checks; add a protected exact-release identity check and independent process verification. Anonymous readiness stays minimal. |
| [Migration script](../scripts/migrate-db.mjs), [migration inventory](db-migration-inventory.md), [storage recovery](operations/storage-recovery.md) | Schema and persistence transitions require explicit approval and recoverability. No automatic migrations, schema repairs or backfills in routine deployment. |
| [App Platform spec](../.do/app.yaml), [staging spec](../.do/staging.yaml), [README](../README.md) | Repository still documents App Platform and legacy deployment assumptions. Determine actual active deployment and writer ownership before cutover; checked-in specs do not prove current live configuration. |

## 3. Proposed interface

Development (non-root): `npm run validate`, `npm run validate -- --ci`, `npm run validate:child -- <stage>`. Local/subset evidence cannot authorize a release.

Operator (proposed, not installed): `sudo vuln status`, `sudo vuln preflight`, `sudo vuln diagnose`, `sudo vuln deploy`, `sudo vuln rollback`, `sudo vuln stop`. Routine deploy resolves reviewed main, displays current/candidate SHA, CI proof, intended target, configuration compatibility and rollback availability, then requests one bounded interactive `DEPLOY` confirmation. Rollback requires `ROLLBACK`. No force, yes, arbitrary command/path or environment bypass. Status/diagnose must not start a process manager, write application data or repair the host. Stop and rollback must remain available when GitHub is unreachable.

Use a non-root Node validation orchestrator plus a narrowly privileged, independently reviewed host controller. A separate installation/upgrade action verifies the controller bundle from a canonical inventory and reviewed digest; application deployment must never execute candidate code as root or self-upgrade privileged code. Use distinct build/runtime/operator identities where feasible; exact paths, user names, service ownership and sudo policy are decisions from host inventory, not assumptions.

### Terminal presentation and branding

Use the supplied [VULN ASCII artwork](assets/branding/vuln-terminal.txt) as the canonical reference for the future operator CLI banner. Preserve its alignment, lettering, spaces and backslashes; do not regenerate or substitute artwork.

```text
 __      ___    _ _      _   _ 
 \ \    / / |  | | |    | \ | |
  \ \  / /| |  | | |    |  \| |
   \ \/ / | |  | | |    | . ` |
    \  /  | |__| | |____| |\  |
     \/    \____/|______|_| \_|
                               
                               
```

The supplied [DEPLOYMENT ASCII artwork](assets/branding/deployment-terminal.txt) is the canonical script-specific title for `sudo vuln deploy`. Display it immediately below the VULN application banner, before the deployment stages. Preserve the uploaded artwork exactly; other commands retain the application banner and an appropriate command label unless additional artwork is approved.

```text
  ___  ___ ___ _    _____   ____  __ ___ _  _ _____ 
 |   \| __| _ \ |  / _ \ \ / /  \/  | __| \| |_   _|
 | |) | _||  _/ |_| (_) \ V /| |\/| | _|| .` | | |  
 |___/|___|_| |____\___/ |_| |_|  |_|___|_|\_| |_|  
                                                    
```

- Display the banner once at the start of interactive deployment/status/diagnostic/recovery commands, following the ABYSS-style terminal presentation. Keep structured stage IDs, PASS/FAIL/WARN/SKIP/RUN labels, durations, failure codes and next actions readable.
- Keep output usable in narrow or non-color terminals; do not rely on color for status. Suppress decorative output in machine-readable JSON mode and noninteractive automation.
- Store both implemented terminal assets in the reviewed controller bundle inventory; verify rendering, whitespace preservation and machine-readable output isolation in tests. The documentation asset is a reference, not an installed controller.

## 4. Phased delivery

### A — Inventory and baseline (read-only)
- Identify authoritative repo/branch, actual running SHA, deployment platform(s), service manager and process tree, scheduler/worker ownership, pending/in-flight jobs, Node/npm/OS versions, storage/disk/memory, reverse proxy, TLS, configuration key names (never values), database targets and migration history.
- Determine whether App Platform deployment remains active or can create a second writer; inventory systemd/cron and external orchestration separately. Establish rollback release and verified isolated restore. Record sanitized evidence privately.
- Establish CI runner compatibility and trust model. Do not run untrusted public PR code on production-connected persistent runners. Establish baseline test and lint status; fix tooling separately without weakening security gates.

- Begin the comprehensive documentation inventory, discrepancy register and README/index reconciliation defined in the [documentation overhaul plan](documentation-overhaul-plan.md).

### B — Unified validation and CI
- Add versioned stage manifest and a fail-closed validator: runtime preflight, locked install (`npm ci`), dependency/security checks, lint, types, unit/regression tests, isolated PostgreSQL integration, host-controller tests, documentation, browser/auth and tenant isolation tests, Next build, both worker builds, built-app smoke and final source identity.
- Inventory all test files including standalone PostgreSQL/rehearsal scripts that are not discovered by a simple test glob. Reuse scanner reservation/concurrency, persistence, runtime supervisor, worker transport, reporting, migrations and customer isolation tests; prove no mandatory omissions/skips.
- Build/test with synthetic credentials, disposable databases and fake connectors. Disable live scanner dispatch, ticket creation, external publication, scheduled imports and real connector access in CI and acceptance. Verify this by negative tests and network/credential isolation, not merely setting a flag.
- Add application-check workflow for reviewed PR heads and main, least-privilege permissions, pinned actions, bounded timeouts, isolated runner, and sanitized machine-readable artifact. Bind schema version, repository, commit/tree, lockfile, workflow identity, run ID/attempt, stage results, build receipt and artifact digest. Publish failure evidence but accept only complete success. Keep existing AppSec and scanner safety workflows; establish required checks/rules with administrator review.

### C — Release controller and artifact integrity
- Proposed structure: `ops/` for launcher, controller, bundle manifest and validation contract; `scripts/testing/` for stage handlers; separate protected state/journal and release directories outside the candidate checkout.
- Resolve main without accepting arbitrary feature branches; verify GitHub workflow/job/run/attempt, exact tested tree, artifact digest, freshness and mandatory coverage. Prefer CI on exact merged main; an ancestor is acceptable only under an explicitly verified identical-tree policy. Missing, partial, stale, changed or unverifiable proof blocks activation.
- Acquire exclusive deployment lock. Preflight current health, schema compatibility (read-only), disk/memory, existing writer, reviewed edge/configuration and eligible rollback. After confirmation recheck evidence and record the exact proposal.
- Build in an isolated fresh source directory with locked dependencies and no production secrets. Build the web app and both worker artifacts before interrupting the live service. Quiesce build processes and independently seal/verify inventory, contents, permissions and provenance. Persist a transaction checkpoint before switching any service.
- Activate only the named Vuln service, respecting actual runtime mode and existing supervisor. No global restart, in-place build, implicit process creation on status or automatic configuration changes. Drain and positively prove old writers exited before permitting a new writer; never start the legacy and split writers together. If a blocked writer holds uncommitted state or drain cannot be proved, stop the deployment before activation and follow the storage recovery procedure.
- Verify exact SHA and process owner/cwd, readReady, writeReady, persistence enabled/reachable/not blocked as applicable, worker ownership and expected auxiliary workers. Check authentication/tenant denial and a representative non-mutating application read. Confirm scheduler recovery and no duplicated jobs or scan/ticket submissions. Record current/previous release, sanitized stage results and failure codes with durations.
- If activation/readiness fails, withdraw candidate and restore last compatible verified release only when writer termination and schema compatibility are proven; otherwise leave a clearly reported safe stopped state. Do not blindly restore databases or start an extra writer.

### D — Isolated rehearsal and failure matrix
- Use an isolated nonproduction target and synthetic data. Test clean install, upgrade, normal deploy, stop, rollback, concurrent deploy lock, cancellation, interrupted build and interrupted activation/journal recovery.
- Inject missing/expired/partial CI, wrong SHA or tree, tampered artifact, insufficient disk, failing lint/build, database unavailable or incompatible, stale worker, persistence blocked, long hydration, scheduler duplication, edge drift and readiness failure after activation.
- Assert pre-activation failure preserves the running release; activation failure restores eligible prior artifact or stops safely; no real integration calls, duplicate writes, lost uncommitted data, leaked secrets or bypassed admission. Record sanitized results for independent review.

### E — Controlled rollout and operations
- Review separate implementation PRs, baseline CI and rehearsal results. Confirm cutover ownership, rollback compatibility and maintenance window with the authorized operator. Install reviewed controller explicitly; keep existing deployment unchanged until the gate is approved.
- Rehearse status/preflight, then deploy the agreed exact release with confirmation. Verify app access, worker/scheduler state, data readiness and release identity. Record evidence privately. Disable any competing deployment path only as part of an approved cutover, not from this branch.
- Update README, deployment and troubleshooting runbooks, operator onboarding, command reference, failure-code catalogue and controller upgrade procedure. Keep historical instructions archived or clearly marked. Subsequent unattended production activation requires a separate security and operational review.

### F — Repository-wide documentation modernization (parallel workstream)
- Audit every tracked document against current implementation, merged changes, tests, configuration and authorized operational evidence; classify it as current, proposed, historical or superseded.
- Consolidate canonical architecture, feature, security, integration, configuration, database, runtime, development and operational references. Preserve historical plans and incident evidence with replacement links.
- Maintain a verified roadmap and documentation index; introduce documentation CI and require matching documentation changes in implementation PRs.
- Follow the independent [documentation overhaul plan](documentation-overhaul-plan.md) for phases, inventory, deliverables and acceptance criteria. Final live runbooks depend on host verification and successful controller rehearsal.

## 5. Acceptance gates

- [ ] Current hosting and single authoritative writer identified; live configuration and protected identities verified.
- [ ] Complete reproducible Linux CI and existing mandatory security gates pass for the candidate.
- [ ] CI artifact provenance, source identity and controller bundle verification tested.
- [ ] Clean build includes both worker artifacts; no production secrets or live external side effects.
- [ ] Isolated backup restore and compatible rollback demonstrated; no implicit migration.
- [ ] Read/write readiness and process identity proven; workers and schedulers remain single-owner.
- [ ] All failure injections demonstrate fail-closed behavior and durable recovery state.
- [ ] Interactive CLI renders the supplied VULN banner and DEPLOYMENT script title accurately, in that order for deploy; structured output remains free of decoration.
- [ ] Operational runbooks reviewed and production cutover separately authorized.
- [ ] Repository-wide documentation audit and overhaul meets its [definition of done](documentation-overhaul-plan.md#definition-of-done), including canonical references, roadmap reconciliation, historical preservation and documentation CI.

## 6. Explicitly unresolved

Actual host topology and runtime mode, deployment path/service name, Node version, database and scheduler ownership, required runner assignment and repository rules, existing CI/test/lint status, acceptance target, maintenance window, credential provisioning, artifact retention/freshness policy, rollback compatibility and whether any legacy auto-deploy is still active. No live server inspection or test execution was performed for this plan.

## 7. Implementation order

1. Inventory + test baseline + documentation inventory and discrepancy register.
2. Validator and complete CI evidence.
3. Controller + immutable releases + unit/rehearsal tests.
4. Isolated runtime integration and failure/recovery exercises.
5. Complete repository documentation overhaul and independently approved cutover; documentation updates run throughout steps 1–4.

No production enablement in the planning branch. Each implementation change should have a narrowly scoped PR and explicit acceptance evidence.
