# Read-only controller inspection (development state)

The repository now contains `ops/vuln.mjs` with `status`, `preflight`, and `diagnose` commands. It has **not** been independently installed as a protected host controller. Do not run this checkout as root or use its output to authorize a deployment. `deploy`, `rollback`, and `stop` are not implemented.

The commands accept only an optional `--json` argument. JSON mode writes one document to stdout and no artwork. Interactive text mode uses the supplied VULN banner. The DEPLOYMENT artwork is present in the renderer for the future deploy command; deploy is rejected by the CLI today. A failed inspection exits nonzero. The commands do not start services, write reports, repair configuration, or change application data.

On Linux, inspection reads `/etc/vuln/controller.json`, then any named state, PID, and resource policy records. These files and their parent directories must be root owned, free of group/other write access and symlinks; files must have one link and be at most 64 KiB. This is a proposed installation contract, not a claim about the current host. The direct-process configuration schema is:

```json
{
  "version": 1,
  "stateFile": "/protected/path/state.json",
  "pidFile": "/protected/path/runtime-pid.json",
  "runtimeUid": 1001,
  "nodeExecutable": "/absolute/path/to/node",
  "entrypoint": "scripts/start-app.mjs",
  "healthUrl": "http://127.0.0.1:3000/api/health",
  "resourcePolicyFile": "/protected/path/resource-policy.json"
}
```

For an existing systemd-managed PM2 service, `serviceUnit` replaces `pidFile`; `stateFile` is optional. The controller asks `systemctl show` for the active service's `MainPID` and reads that daemon's `/proc` descendants. It does not invoke `pm2`, which could create another daemon. It identifies exactly one application supervisor by its Node entrypoint, verifies its UID, executable and working directory, then checks each direct child's UID, executable, working directory, runtime script and role. It rechecks PID start times after inspection to detect reuse during the scan. Only whitelisted runtime booleans are reported; raw environment values are never returned. An ambiguous or incomplete topology fails closed. A PM2 name alone is not an identity proof.

```json
{
  "version": 1,
  "serviceUnit": "pm2-example.service",
  "runtimeUid": 1001,
  "nodeExecutable": "/absolute/path/to/node",
  "entrypoint": "scripts/start-app.mjs",
  "healthUrl": "http://127.0.0.1:3000/api/health",
  "resourcePolicyFile": "/protected/path/resource-policy.json"
}
```

In direct-process mode, `state.json` must contain `version: 1`, an absolute `cwd` for the current release, and a 40-character lowercase Git commit `sha`. The PID record must contain a positive integer `pid` and its `/proc/<pid>/stat` start ticks as a decimal string. Process inspection compares the PID start time, real UID, executable, working directory, and exact Node entrypoint argument. Only after that match does it probe the loopback health route, requiring `readReady`, `writeReady`, and enabled, reachable, unblocked persistence. The reported SHA is a protected state assertion; artifact integrity and an independent served-release identity check remain to be built.

The optional protected resource policy contains version 1 and validated numeric thresholds: `minCpu`, `runtimeCpuReserve`, `maxBuildWorkers`, `buildMemoryMiB` (per build worker), `hydrationMemoryMiB`, `runtimeGrowthMiB`, `memoryReserveMiB`, `buildDiskMiB`, `rollbackDiskMiB`, `diskReserveMiB`, and positive `nodeHeapMiB` values for `web`, `worker`, `summary`, and `build`. Status, preflight, and diagnostics sample host CPU architecture, CPU capacity, memory, swap, storage, and the complete observed application process tree. CPU and memory respect effective cgroup v2 limits, including parent cgroups. Build concurrency is bounded by policy, remaining CPU and memory; the combined configured Node heap budget is checked against effective available memory. A resource failure or unverified artifact architecture blocks readiness. A protected state record may store a prior `resources` snapshot for capacity-change reporting. The sampler is called anew for each command; future build and activation paths must sample again immediately before work.

PM2 service mode can inspect a live topology without a state record, but will report artifact architecture as unverified. Neither a checkout SHA nor a process working directory proves the running build. The sampler also reads the Linux boot ID. If a protected baseline records a different boot ID, all commands report `REBOOT_RECONCILIATION_REQUIRED`; reconciliation is manual until a trusted state writer and recovery contract exist. A durable capacity baseline is still pending.

`preflight` reports `WORKER_DRAIN_UNVERIFIED` and `ACTIVATION_NOT_IMPLEMENTED` until job ownership and the activation engine are verified. Without configured and passing CI evidence it also reports `CI_EVIDENCE_UNVERIFIED`. A service-mode controller configuration can name root-protected `evidenceProposalFile` and `evidenceCredentialFile` paths together. The proposal pins version 1, commit SHA, workflow name/ID/path, job, run ID/attempt and approved archive hosts; the credential file contains version 1 and a token. Preflight checks these through the [authenticated verifier](../ops/verify-ci-evidence.mjs) and returns only sanitized identity and status, never the token. The [versioned evidence report assessor](../ops/validation-contract.json) checks the complete report against authenticated source/run metadata. Its `releaseArtifactSha256` field is a CI expectation; the transaction independently compares it with the locally built and activated release.

The repository also contains an [exclusive deployment lock primitive](../ops/lock.mjs). It creates a protected lock directory atomically and rejects a second owner. Interrupted or tampered lock records remain locked for reviewed recovery; the code never removes a lock based only on elapsed time or PID. No activation path uses it yet.

The [deployment journal primitive](../ops/journal.mjs) writes numbered, checksummed, synced records for preparation, CI evidence binding, build, drain, activation, and verification. The evidence record binds tree SHA, run ID, attempt and release artifact digest before build; later records chain to it. A truncated, changed, or interrupted sequence reports recovery required. A stopped sequence also requires review; the journal does not claim that pending writes were committed or that rollback is eligible. The deployment engine must hold the lock and verify the writer and scheduler contracts before advancing this journal.

An [isolated transaction runner](../ops/transaction.mjs) now connects the lock and journal to required adapter results. It checks trusted evidence, runtime generation, resources before build and activation, artifact integrity, scheduler exclusivity, admission freeze, durable writer drain, and post-activation readiness. The artifact verifier and active-release result must return the exact digest authenticated by CI for this transaction. A failed adapter leaves the lock and journal for review. Only a verified active result releases the lock. The runner has no production adapters or CLI path yet; isolated tests inject failures and concurrent operations before any real service integration.

The [GitHub evidence reader](../ops/github-evidence.mjs) requests exact main-branch run, workflow definition, run-attempt job, commit tree, lockfile and artifact metadata from the fixed GitHub API origin using a caller-supplied token. It rejects incomplete pagination, wrong source or attempt, failed jobs, changed workflow path, invalid Git blob content, and expired or ambiguous artifacts. The report artifact name must include the exact run ID and attempt (`validation-evidence-<run ID>-<attempt>`). Its downloader follows one HTTPS redirect to an operator-reviewed exact hostname and does not forward the token to that host. The [archive verifier](../ops/report-archive.mjs) checks the trusted SHA-256 digest and reads one bounded `validation-report.json` member without extracting files. The [composed verifier](../ops/verify-ci-evidence.mjs) checks that report against authenticated identity, mandatory stages and gates, and a separately sealed release digest. Synthetic positive and negative tests exercise this chain. Protected credential loading, production configuration of approved archive hosts, the complete mandatory Linux CI producer, and a sealed release builder remain open; the read-only CLI does not call the verifier or authorize deployment.

An [artifact inventory verifier](../ops/artifact.mjs) hashes the exact regular-file tree, records modes and directories, and rejects hardlinks, symlinks, and environment files. The [release publication path](../ops/release-publication.mjs) copies a prepared candidate into a protected versioned directory, checks each source file while copying, syncs the result and verifies the complete artifact against the CI digest before publication. The transaction runner carries that exact release path and digest into activation. Isolated Linux tests exercise publication and transaction binding. The non-root isolated build executor and service activation adapter are still open, so this path cannot yet deploy an application.

The [controller bundle inventory](../ops/controller-bundle.mjs) names the exact runtime source, validation contract, and both terminal art files. Its digest includes each path, byte length and contents. The [publication primitive](../ops/installer.mjs) requires an externally reviewed digest, reads each source file once without following symlinks, and writes a new version directory under a protected parent with synced files and directories. It refuses to overwrite an existing version and checks the published digest. A separate command-installation primitive checks the sealed bundle again and atomically installs a privileged Node launcher, refusing an unprotected existing command. Isolated tests exercise publication, changed-source rejection and Linux command installation.

The [installer entrypoint](../ops/install-controller.mjs) must be separately reviewed and copied with its three sibling modules (`installer.mjs`, `controller-bundle.mjs`, `inspection.mjs`) into a root-owned, non-writable directory before execution. It refuses a development checkout, requires root, and reads `/etc/vuln/installer.json` through protected-file checks. That configuration has exactly `version: 1`, `destinationParent`, `commandPath` and `nodeExecutable`, all absolute paths. The operator must supply the externally reviewed bundle digest. The entrypoint publishes a new version before changing the command. No production installer, config or sudo policy has been installed or approved; this repository code is for isolated acceptance testing.
