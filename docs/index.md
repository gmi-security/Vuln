# VULN documentation

This index is a starting point for navigating the repository. Documents linked here have different dates and purposes; check their status and the underlying code before treating them as current operational instructions. A complete repository-wide audit is still in progress.

| I want to… | Start here |
| --- | --- |
| Understand the application | [README](../README.md) and the relevant routes under [app](../app) |
| Plan the deployment controller | [Unified deployment plan](unified-deployment-plan.md) and [controller infrastructure plan](unified-controller-infrastructure-plan.md) |
| Inspect the controller work in progress | [Read-only controller commands and limits](controller-readonly.md) |
| Follow the documentation work | [Documentation overhaul plan](documentation-overhaul-plan.md), [inventory](documentation-inventory.md), [baseline evidence](evidence/deployment-documentation-baseline-20261214.md) and [README plan](readme-modernization-plan.md) |
| Understand runtime and persistence | [Responsive runtime plan](responsive-runtime-plan.md), [storage recovery](operations/storage-recovery.md) and [platform store cutover](platform-store-cutover.md) |
| Review database changes | [Migration inventory](db-migration-inventory.md) and [SQL documents](sql) |
| Understand connector configuration | [Connector registry](customer-connector-registry.md), [customer source authority](customer-source-authority.md) and [sync schedule](connector-sync-schedule.md) |
| Review scan safeguards | [External scan admission](external-scan-admission.md), [controlled dispatch](external-scan-controlled-dispatch.md) and [reconciliation](external-scan-reconciliation.md) |
| Understand background workers | [Reporting worker](customer-reporting-worker.md) and [Spotlight summary worker](spotlight-summary-worker.md) |
| Read a historical release proposal | [Vuln2.0 combined release](vuln2-combined-release.md) and [step-one rollout](rollout-step-one.md) |

## Status of this index

The proposed controller is not installed by this branch. No live inventory or present-day deployment state has been verified here. Historical incident and rollout documents may contain superseded instructions; preserve them as evidence and follow only procedures verified for the actual environment.

The [documentation overhaul plan](documentation-overhaul-plan.md) calls for auditing every tracked document and establishing authoritative references. This index does not claim that work is complete.

For the currently selected navigation and planning documents, run `npm run check:docs`. The check covers local inline links and Markdown heading anchors in those named files; it does not validate every document, reference-style links, external URLs, or the accuracy of the linked content. Its successful result is not an audit of the full inventory.
