# Deployment and documentation baseline — December 14, 2026

This is a local development observation for draft PR #146, not production or Linux CI evidence. Repository baseline: `880ba57`. The development host is Windows with Node 24.16.0 and npm 11.13.0.

## Observed checks

| Check | Result |
| --- | --- |
| `npm ci` | Completed. npm reported peer-dependency overrides and 11 vulnerabilities: 9 moderate, 1 high and 1 critical. No automatic remediation was applied. |
| `npx tsc --noEmit --incremental false --pretty false` | Passed. |
| `npm run lint` | Failed because ESLint 10.13.0 did not find an `eslint.config.*` file. |
| `node --experimental-vm-modules --test tests/browser-polling.test.mjs tests/company-name.test.mjs` | Both files failed at startup: installed TypeScript 7.0.2 did not expose the compiler API fields used by those tests. This is a two-file sample, not the full suite. |
| `node -p` inspection of the installed TypeScript package | Version 7.0.2; `ModuleKind` and `transpileModule` were undefined. |

The initial test attempt omitted `--experimental-vm-modules` and also failed on `SourceTextModule`; the rerun above used the required flag and exposed the TypeScript API issue. No dependency versions or security gate thresholds were changed to make these checks pass.

## Inventory and open work

The tracked tree contained 136 Markdown and documentation SQL files at the baseline. [The snapshot register](../documentation-inventory.md) lists them as pending review; listing a file is not an audit or a classification. There are 253 tracked paths under `tests/`, including helpers and non-test files, so this count is not a test-case count or proof of coverage.

Live deployment topology, process and scheduler ownership, data authority, backup/restore and acceptance conditions remain unverified. Full Linux CI, application build, worker builds, test inventory and isolated deployment rehearsals remain outstanding. The dependency and lint failures must be diagnosed and resolved in reviewed changes before a complete validation contract can pass.
