# Dependency PR reconciliation — December 14, 2026

This records repository evidence for PR #146. It is not a complete dependency or security assessment. The VULN main commit examined was `12386d8ffdab4a7d26242493f2fbad3518726652`. Recheck the current PR and main states before integrating changes.

| PR | Observed status | Relevance |
| --- | --- | --- |
| [#105](https://github.com/gmi-security/Vuln/pull/105) | Merged | Updated TypeScript to 7.0.2. The installed package in the initial Windows baseline lacks compiler APIs used by sampled tests. |
| [#103](https://github.com/gmi-security/Vuln/pull/103) | Merged | Updated `eslint-config-next` to 16.4.3. This does not itself supply the repository's missing ESLint configuration. |
| [#131](https://github.com/gmi-security/Vuln/pull/131) | Merged | Updated Next.js to 16.5.0. |
| [#144](https://github.com/gmi-security/Vuln/pull/144) | Open | Proposes an ESLint version update; it is not evidence that lint configuration or compatibility is resolved. |
| [#141](https://github.com/gmi-security/Vuln/pull/141) | Open | Proposes a cross-spawn update; reconcile it with the current dependency audit before making overlapping changes. |
| [#139](https://github.com/gmi-security/Vuln/pull/139) | Open | Includes a TypeScript 5 compiler API restoration, standalone summary-worker build changes, startup test updates and company-CVE changes. It is a candidate dependency, not a merged or accepted fix. Review its full diff and test evidence before deciding how to integrate. |

Do not automatically downgrade TypeScript, duplicate #139's work, merge these PRs, or mark the checklist complete based only on their titles. Re-run the affected tests, both worker builds and security checks on the exact integrated candidate.

On the Windows development baseline with TypeScript 7.0.2, both `npm run build:summary-worker` and `npm run build:reporting-worker` failed with TS5108 because their configurations use the removed `moduleResolution=node10` option. PR #139's proposed compiler version and worker changes must be evaluated against both builds, rather than assuming either build is fixed.

## npm audit snapshot

On December 14, the installed lockfile produced 11 findings: 9 moderate, 1 high and 1 critical. The critical finding is `cross-spawn@7.0.6` through ESLint; [#141](https://github.com/gmi-security/Vuln/pull/141) proposes updating it. The high finding is `zod@4.4.3` through `eslint-config-next` / `eslint-plugin-react-hooks`. The moderate findings include `minimatch` and packages affected through it. These are dependency-audit classifications, not an assessment of exploitability in this application.

The audit reported fixes available, but their compatibility and the combined resulting lockfile have not been verified. No finding has been waived or declared fixed. Re-run the audit after the applicable reviewed PRs are integrated and verify all mandatory security gates.
