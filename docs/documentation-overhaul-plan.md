# Vuln documentation overhaul — implementation plan

Status: **proposed; documentation program, not a claim that the overhaul is complete**.
Companion to the [unified deployment plan](unified-deployment-plan.md). Baseline: main commit `12386d8ffdab4a7d26242493f2fbad3518726652`, reviewed December 14, 2026. Scope is the entire Vuln repository, not just deployment documentation.

## Objectives

- Establish a single current, navigable source of truth for engineers, operators and reviewers.
- Reconcile every existing document with implemented source, configuration, tests, merged changes and, where relevant, authorized live evidence.
- Clearly distinguish implemented capability, validated behavior, live deployment, proposed work, historical evidence and superseded guidance.
- Preserve operational knowledge and recovery procedures while retiring contradictory or obsolete instructions.
- Make documentation updates part of the normal pull request and release lifecycle.

**README work:** Follow the dedicated [ABYSS-inspired VULN README plan](readme-modernization-plan.md) for the intended layout, claim verification and acceptance criteria.

## Confirmed initial findings

The existing [README](../README.md) still describes deployment to an old App Platform branch, no login and an in-memory store. These descriptions conflict with the present NextAuth dependency, database migration inventory, runtime supervisor and health route. The [App Platform spec](../.do/app.yaml) and [staging spec](../.do/staging.yaml) need live reconciliation before being designated active or historical. No live infrastructure review has yet occurred.

There are numerous overlapping platform migration plans, customer-routing documents, release gates, recovery notes, implementation plans and dated evidence files. Their titles alone do not establish whether they are current. Audit them individually rather than deleting or rewriting history indiscriminately.

## Target information architecture

The paths below are proposed canonical pages. Existing specialized documents may be retained, linked or consolidated where appropriate after review; do not create duplicate sources of truth.

| Proposed page | Required content |
| --- | --- |
| README.md | Product purpose, current verified capabilities, architecture overview, prerequisites, safe quick start, documentation index, development workflow and verified deployment status. |
| docs/index.md | Audience-based navigation, canonical references, status legend and historical archive links. |
| docs/getting-started.md | Local setup, supported Node/npm versions, synthetic development configuration, database fixtures and safe validation. |
| docs/architecture.md | Application/data flow diagrams, Next.js routes, source authority, database and runtime topology, worker/reader separation and failure boundaries. |
| docs/feature-reference.md | Vulnerability findings, CVE lookup, assets, customer reporting, risk scoring, dashboards, remediation, scan orchestration and supported integration surfaces; verify each against current code. |
| docs/security-architecture.md | Authentication, roles/tenant boundaries, credential handling, protected routes, external scan admission, supply-chain controls and logging/redaction. |
| docs/configuration-reference.md | Environment variable names, types/defaults, required/optional status, runtime/build scope and safe examples; never real secrets or sensitive topology. |
| docs/integration-reference.md | Connector catalog, source-of-truth rules, permissions, routing, synchronization, failure behavior, rate limits, data freshness and supported configuration. |
| docs/database-management.md | Data ownership, storage modes, migration inventory, schema compatibility, backup/restore, recovery and explicit approval gates. |
| docs/runtime-and-workers.md | Runtime modes, process topology, supervisor, scheduler ownership, jobs, locks, durable checkpoints, read/write readiness, drain and restart semantics. |
| docs/development-workflow.md | Local development, contribution standards, test inventory, CI contracts, PR review and release workflow. |
| docs/operator-lifecycle.md | Actual supported deployment, preflight, status, stop, rollback, release evidence and safe failure behavior; future controller commands remain explicitly proposed until implemented. |
| docs/controller-installation.md | Reviewed installation/upgrade and trust boundaries once implemented; never present an uninstalled controller as available. |
| docs/command-reference.md | Verified commands, arguments, execution identity, prerequisites, side effects and exit codes. |
| docs/troubleshooting.md | Symptom-based diagnostics, health interpretation, storage recovery, worker/scheduler failures, scanner reconciliation, rollback and escalation. |
| docs/failure-codes.md | Implemented machine-readable failure codes, responsible stages, safe next steps and links to runbooks. |
| docs/operator-onboarding.md | Authorized access, least privilege, required knowledge and safe operational handoff; private details outside the public repository. |
| docs/development-roadmap.md | Completed work with evidence, active priorities, planned milestones, dependencies and unresolved decisions. No stale next-production target. |
| docs/history/index.md | Archived plans, superseded procedures and dated evidence with replacement links and provenance. |

Use diagrams where they communicate actual boundaries: system/context, connector/data flow, read/write runtime, scan/ticket lifecycle and deployment/rollback. Keep diagrams in version control and update them when contracts change.

## Full inventory and disposition

At the baseline, the following groups cover the existing Markdown corpus. The audit must enumerate **every** tracked Markdown file (including nested directories), SQL runbooks under docs/sql, configuration examples and referenced scripts. Re-run inventory against the implementation branch before sign-off.

| Existing area | Initial review focus |
| --- | --- |
| README.md; .do/*.yaml; environment examples | Correct obsolete setup/deployment claims; compare real runtime and config; keep config changes separate from documentation edits. |
| docs/connector-*; docs/customer-*; docs/source-platform-comparison.md | Consolidate connector registry, source authority, customer mapping, routing, synchronization, reporting and integration status. |
| docs/crowdstrike-*; docs/spotlight-*; docs/defender-*; docs/elastic-* | Reconcile current storage, query, publication, scheduled imports and source ownership; preserve distinct provider limitations. |
| docs/external-*; docs/nessus-*; docs/greenbone-*; docs/verified-greenbone-capacity.md | Verify scan safety, admission, capacity, reservation, reconciliation and terminal-proof procedures; separate historical tests from operator instructions. |
| docs/connectwise-*; docs/cve-*; docs/top-fixes-and-manual-tickets.md; docs/unique-cve-severity-tiles.md; docs/exprt-ranked-cves.md | Review remediation/ticket semantics, permission boundaries, CVE risk and user-facing behavior. |
| docs/db-migration-inventory.md; docs/platform-*; docs/shadow-*; docs/gate3-4-recovery.md; docs/rollout-step-one.md; docs/vuln2-combined-release.md | Identify current source authority, cutover state, historical transitions and unresolved dependencies. |
| docs/operations/; docs/persistence-save-recovery.md; docs/responsive-runtime-plan.md; docs/save-reader-lifecycle-plan.md | Preserve recovery evidence; reconcile runtime supervisor, readiness, ownership and operational procedures. |
| docs/reporting-release-gate.md; docs/executive-report-calculation.md; docs/daily-open-vulnerability-trend.md; docs/query-dashboard-design.md | Verify reporting contracts, metrics, release gates and dashboard behavior. |
| docs/evidence/; docs/superpowers/plans/; docs/superpowers/specs/ | Preserve dated evidence and decision history; mark historical/superseded with replacement pointers where justified. Do not turn historical test results into current live claims. |
| docs/sql/ | Cross-reference every script to its purpose, target, privileges, transactional effects, version and recovery prerequisites. No automatic execution. |
| docs/unified-deployment-plan.md; this plan | Mark as proposals until implementation and acceptance evidence exist. |

For each file, record path, audience, subject, owner/reviewer, current status, last verified commit/date, supporting source/test references, replacement path if any, and disposition: retain, revise, consolidate, archive, or remove only after explicit review. Ensure one authoritative page per operational contract. Where old links matter, preserve a redirect/stub or update all incoming references. Do not discard incident/recovery evidence.

## Execution phases

### D0 — Inventory and fact gathering

Generate the complete documentation register from the tracked tree. Read each document and inspect the relevant implementation, schema, API routes, tests, workflows and configuration. Verify merged status and recent changes. Record live facts only from authorized, sanitized evidence; mark unverified host facts as such. Review repository visibility before adding infrastructure or customer details.

### D1 — Navigation and onboarding

Rewrite README and create the documentation index, safe developer onboarding and product/feature overview. Establish consistent headings, terminology, relative links and implemented/proposed/historical labels. Remove stale operational recommendations from prominent current pages without losing their historical provenance.

### D2 — Technical and functional documentation

Produce the architecture, feature, integration, configuration, database, security and runtime references. Reconcile overlapping provider/customer documents against actual implementation and tests; maintain detailed safety and recovery contracts. Include versioned diagrams and verified examples. Avoid changing product behavior to match outdated documentation.

### D3 — Operational documentation

Document the existing supported deployment procedure only after host inventory. As the unified controller is implemented, update lifecycle, installation, troubleshooting, command/failure references and onboarding in the same implementation PRs. Validate commands and side effects in isolated rehearsal; do not run live mutation commands merely to verify docs.

### D4 — Historical consolidation and roadmap

Archive superseded plans with original dates and replacement links; retain evidence and explicitly identify unverified or unfinished work. Build a current roadmap from merged implementation and verified release status. Preserve distinct plans if they still govern unresolved work. Never infer deployment from merge alone.

### D5 — Continuous documentation quality

Add a documentation validation stage to the unified validator and a fast documentation-only CI check if useful. Check relative links and anchors, referenced paths, index completeness, duplicate canonical topics, status metadata, broken diagrams and selected command/config examples against source. Automated checks supplement, not replace, review. Require PRs changing interfaces, architecture, configuration, schema, behavior or release procedures to update their canonical docs or justify why no change is needed. Review the roadmap on releases and periodically audit stale docs; record owner and review cadence.

## Definition of done

- [ ] Full inventory reconciles against the tracked tree; every existing document has a reviewed disposition.
- [ ] README and documentation index describe the actual application and link to all canonical domains.
- [ ] Current docs match source, tests and reviewed configuration; proposed/historical material is unmistakably labeled.
- [ ] All operational instructions have verified prerequisites, identities, side effects, failure paths and recovery boundaries.
- [ ] All configuration and integration references are reviewed without exposing credentials, private customer data or protected host details.
- [ ] Roadmap distinguishes merged, deployed, validated, in-progress and planned work with dated evidence.
- [ ] Historical plans and incident evidence remain accessible; no dangling relative links or ambiguous duplicate procedures.
- [ ] Documentation validation passes locally and in CI; reviewer verifies technical accuracy and operator usability.
- [ ] Documentation changes accompany each deployment-controller phase rather than waiting for the end.

## Dependencies and boundaries

This is a documentation-first effort that runs alongside the deployment modernization. Current architecture and development documentation can be reconciled immediately; final live operational procedures, commands and deployment status depend on verified infrastructure and the controller implementation. No repository rename, code/workflow changes, production actions, secret collection or removal of historical records is authorized by this plan.
