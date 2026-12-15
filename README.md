# VULN

**GMI's vulnerability management console.** VULN brings vulnerability findings, scanner activity, customer context and remediation workflows into one workspace.

**Deployment status:** verify on the host · **Current planning:** unified deployment and documentation modernization

[Documentation](docs/index.md) · [Deployment plan](docs/unified-deployment-plan.md) · [Controller integration](docs/unified-controller-infrastructure-plan.md) · [Documentation plan](docs/documentation-overhaul-plan.md)

## Current capabilities

The areas below exist in the repository. A page or integration in the codebase does not establish that it is enabled, configured or deployed in a particular environment.

| Area | What the application supports |
| --- | --- |
| Vulnerability posture | Dashboard, findings, asset coverage, prioritization, risk quantification and SLA views. |
| Customers and reporting | Company views, customer-scoped source routing and reporting workflows. |
| Scanning | Scan management, scheduling, scanner telemetry and external-scan admission and reconciliation. |
| Remediation | Prioritization and ticket workflows, including ConnectWise integration. |
| Integrations | Connector and source-specific views, including CrowdStrike, Defender and Elastic vulnerability data. Availability depends on configuration and authorization. |
| Application security | AppSec views and repository security scanning workflows. |
| Access | GitHub OAuth with organization membership checks; protected routes and additional endpoint-specific authorization. |

Consult the source and the linked references below for permissions, customer scope, data freshness and feature flags. An unavailable integration does not establish that there are zero findings.

## Current work

| Workstream | Status |
| --- | --- |
| Unified deployment controller | In development. Read-only inspection, authenticated evidence verification, protected bundle publication and an isolated transaction runner exist. Complete CI production, installed lifecycle commands, immutable application releases and recovery remain open. |
| Documentation modernization | Underway across the repository, including architecture, integrations, operations and historical records. |
| Product roadmap | Further priorities and their order need review against current merged work and operator evidence. |

The proposed `sudo vuln deploy` command is **not yet an installed or verified deployment method**. See the [controller development status](docs/controller-readonly.md) and [integration plan](docs/unified-controller-infrastructure-plan.md) for current boundaries and rollout gates.

## Architecture

VULN is a Next.js application with server-side routes and a PostgreSQL-backed persistence option. Production configuration requires persistent storage; the environment example warns that an in-memory store loses data on restart. The application supports a normal runtime and an optional Linux split runtime, with separate web and worker roles. Reporting and Spotlight summary workers have separate build artifacts and configuration.

GitHub OAuth and organization membership checks are implemented in the application. Individual routes and integrations apply additional access controls; their presence does not imply every endpoint uses the same authorization mechanism.

[VulnV2](https://github.com/gmi-security/VulnV2) and [GMI MCP](https://github.com/gmi-security/gmi-mcp) are separate repositories. Their services and deployment paths are outside the initial proposed VULN controller scope.

## Development

For a clean development checkout, install the locked dependencies and start the development server:

```sh
npm ci
npm run dev
```

Use isolated test data, a non-production database and synthetic or disabled integrations. `VULN_DISABLE_SCHEDULER` does not disable every manual integration action; do not provide production credentials to a development or test environment. Review [.env.example](.env.example) before configuration and keep secrets outside the repository.

Run `npm run validate` for the partial local validation profile, or `npm run validate:child -- docs` for its documentation check. The current local profile checks lint, types, the inventoried unit suite, controller tests, selected documentation and both worker builds. It does not install dependencies or run the full database, security, browser and built-app matrix. `npm run validate -- --ci` intentionally fails until the full mandatory CI producer is implemented.

Other existing scripts include `npm run lint`, `npm run build`, `npm run build:summary-worker` and `npm run build:reporting-worker`. Confirm the appropriate Node/npm versions and run the relevant tests for a change; the production runtime and current deployment are not verified by this README.

## Operations and recovery

The checked-in DigitalOcean App Platform specifications and dated rollout documents describe particular configurations or historical plans. Verify the live deployment, process owners, storage authority, workers, jobs and recovery procedures before using them as operational instructions.

The [storage recovery guide](docs/operations/storage-recovery.md) describes preservation of pending in-memory changes, writer ownership and recovery checks. A Git reset alone does not restore database state or necessarily recover unsaved analyst changes. Schema migrations and production deployment require their own reviewed procedures.

## Find what you need

| Task | Reference |
| --- | --- |
| Understand the planned controller | [Unified deployment plan](docs/unified-deployment-plan.md) · [Infrastructure integration](docs/unified-controller-infrastructure-plan.md) |
| Review documentation work | [Documentation overhaul](docs/documentation-overhaul-plan.md) · [README modernization plan](docs/readme-modernization-plan.md) |
| Understand persistence and recovery | [Storage recovery](docs/operations/storage-recovery.md) · [Database migration inventory](docs/db-migration-inventory.md) · [Platform store cutover](docs/platform-store-cutover.md) |
| Review customer and connector routing | [Customer connector registry](docs/customer-connector-registry.md) · [Connector sync schedule](docs/connector-sync-schedule.md) |
| Review scanner safety | [External scan admission](docs/external-scan-admission.md) · [Dispatch](docs/external-scan-controlled-dispatch.md) · [Reconciliation](docs/external-scan-reconciliation.md) |
| Understand background workers | [Customer reporting worker](docs/customer-reporting-worker.md) · [Spotlight summary worker](docs/spotlight-summary-worker.md) |

Some linked plans and incident records are dated. Their observations are evidence from their stated dates, not proof of current production configuration.

## Contributing

Use a scoped branch and pull request, run the checks relevant to the change, and update the associated documentation. Keep current capabilities, proposed work, merged changes and verified deployments distinct. Preserve historical recovery evidence when replacing outdated guidance.
