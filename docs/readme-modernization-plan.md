# VULN README modernization plan

**Status:** Proposed documentation work. This plan does not change the application or assert that any release is deployed. Companion to the [repository documentation overhaul](documentation-overhaul-plan.md) and [unified deployment plan](unified-deployment-plan.md).

**Reference:** [ABYSS README](https://github.com/gmi-security/ABYSS/blob/ea9588c606b65f3e67a8e43b70f2addc2999b6c7/README.md). Adopt its clear, visually structured presentation and current-status discipline while describing VULN's own product, architecture, branding and actual operations.

## Objective

Replace the outdated [VULN README](../README.md) with a concise, useful front door for engineers, analysts, operators and reviewers. Explain what VULN does today, how its components fit together, where the project is going and where readers can find reliable detail. Preserve the broader repository-wide documentation overhaul as a parallel workstream.

The existing README describes an old App Platform branch, no login and an in-memory-only application. These statements must be reconciled against current source and verified deployment evidence; historical configuration files must not be presented as the live production procedure.

## Proposed README layout

| Order | Section | VULN-specific content and verification |
| --- | --- | --- |
| 1 | **Brand and product introduction** | A VULN banner if an approved, repository-compatible asset is available; product name, short accurate description and relationship to the GMI security stack. The supplied terminal ASCII files are CLI references, not automatically a GitHub banner. No approved README image is currently tracked; use a clean text heading until one is provided or approved. |
| 2 | **At-a-glance status and navigation** | Links to the roadmap, documentation index, architecture and controller plan once those paths exist. State product/access/deployment status only from current evidence, with date; say unverified where necessary. Never include sensitive internal addresses or customer details. |
| 3 | **Current capabilities** | A readable table of code-backed capabilities: dashboard and findings, asset/customer views, prioritization and risk, remediation/ticket workflows, scanning and schedules, connector management, AppSec, reporting and security/access. Confirm each against current routes, implementation, authorization and tests; distinguish available code from enabled integrations and actual live use. |
| 4 | **Next product milestones** | A concise table of genuinely current priorities, based on the reviewed roadmap and merged/open work. Include the proposed unified deployment controller and documentation overhaul as planned work, not shipped features. Confirm other product priorities before claiming an order or schedule. |
| 5 | **Application and architecture** | Explain the Next.js UI/API, authentication and tenant boundaries, PostgreSQL persistence, supported normal/split runtime and separately built workers, connector/source relationships, and external systems. Identify VulnV2 and GMI MCP as separate repositories where relevant; do not imply the new controller manages them. Include a simple reviewed architecture diagram only after dependencies and source-of-truth boundaries are verified. |
| 6 | **Primary commands** | Show only commands verified for a clean, synthetic non-production environment, with confirmed Node/npm prerequisites and side effects. Link to detailed setup and validation rather than pasting secrets or live endpoints. The proposed `sudo vuln deploy` must be clearly labeled *planned* until implemented, installed and verified; do not present it as today's deploy command. |
| 7 | **Operational status** | Concisely distinguish code merged, validation evidence, release deployed, integrations enabled and acceptance/authorization. Include host, process manager or URL only when verified and suitable for this public repository. Link to the real operator runbook once verified; label older deployment documents historical where appropriate. |
| 8 | **Find what you need** | Audience-oriented table for getting started, architecture, integrations, security, database/recovery, development/CI, deployment, troubleshooting, roadmap and history. Link only to files/anchors that exist in the same change or already exist. |
| 9 | **Contributing and maintenance** | Branch/PR and validation expectations grounded in actual repo policy. Require README/roadmap updates when capabilities or priorities change, and archive stale milestones instead of presenting them as next work. |

## Evidence to collect before writing

- [ ] Pin the main commit and date used for the rewrite; inspect the latest merged changes and the planned branch's relevant PRs. Record which claims are code-verified and which require live evidence.
- [ ] Read actual pages, APIs, integration implementations, authentication/authorization and tests before describing feature or connector behavior. Distinguish source data, scanner orchestration, imported findings, actual ticket actions, and demonstrated limitations.
- [ ] Reconcile the existing [runtime supervisor](../scripts/start-app.mjs), [health route](../app/api/health/route.ts), [storage recovery](operations/storage-recovery.md), worker and connector documentation. Avoid asserting a particular storage mode, worker or scheduler is enabled in production without authorized host evidence.
- [ ] Verify the actual npm scripts, package lock and supported runtime. Check setup commands in an isolated environment with synthetic inputs and no live providers; do not invent `validate` or `sudo vuln` commands before implementation.
- [ ] Review the intended product roadmap with current project evidence. Keep unverified future priorities as proposals, not commitments.
- [ ] Review branding assets and repository visibility. Do not publish credentials, private topology, customer identifiers, screenshots containing sensitive data or unapproved art.

## Implementation steps

1. **Build a claim inventory.** Create a temporary mapping of each proposed README statement to its source/test or dated authorized operating evidence; identify unknowns. Recheck main before publishing.
2. **Draft the README using the layout above.** Keep the top portion scannable, use short tables and plain language, and move detailed operational steps into their authoritative documentation. Separate existing capabilities, planned work and unverified live state.
3. **Create or reconcile supporting navigation.** Introduce the documentation index, roadmap and other canonical pages only when their contents are supported; otherwise link existing accurate documents and label planned pages in the overhaul plan rather than adding broken links.
4. **Validate.** Check every Markdown file/anchor link, image path and command; review the rendered layout on desktop and narrow screens. Verify proposed status labels, source citations, absence of secrets and current branch/commit references. Get technical and operator review for claims about runtime and deployment.
5. **Publish with the documentation work.** Submit the README and any necessary supporting docs in a scoped review change. After merge, distinguish the merged documentation from the deployed application; update it as capabilities and priorities change.

## Acceptance criteria

- [ ] The README communicates VULN's purpose, verified capabilities, architecture and current direction in the same clear, navigable spirit as ABYSS.
- [ ] Login, persistence, connectors and deployment information match current evidence; the obsolete in-memory/no-login and old-branch directions are removed.
- [ ] Every planned controller command and future milestone is labeled as proposed until it exists and is verified.
- [ ] Product claims cite or link to current authoritative docs, source or tests; unsupported live claims are labeled unknown.
- [ ] All links, anchors, images and tested commands work; public content contains no credentials, private customer information or sensitive infrastructure details.
- [ ] Navigation and the roadmap have named maintenance responsibility, and outdated milestones are moved to dated history.
