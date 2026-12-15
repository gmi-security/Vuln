# Read-only controller inspection (development state)

The repository now contains `ops/vuln.mjs` with `status`, `preflight`, and `diagnose` commands. It has **not** been independently installed as a protected host controller. Do not run this checkout as root or use its output to authorize a deployment. `deploy`, `rollback`, and `stop` are not implemented.

The commands accept only an optional `--json` argument. JSON mode writes one document to stdout and no artwork. Interactive text mode uses the supplied VULN banner. The DEPLOYMENT artwork is present in the renderer for the future deploy command; deploy is rejected by the CLI today. A failed inspection exits nonzero. The commands do not start services, write reports, repair configuration, or change application data.

On Linux, inspection reads `/etc/vuln/controller.json`, then its named state and PID records. All three files and their parent directories must be root owned, free of group/other write access and symlinks; files must have one link and be at most 64 KiB. This is a proposed installation contract, not a claim about the current host. The configuration schema is:

```json
{
  "version": 1,
  "stateFile": "/protected/path/state.json",
  "pidFile": "/protected/path/runtime-pid.json",
  "runtimeUid": 1001,
  "nodeExecutable": "/absolute/path/to/node",
  "entrypoint": "scripts/start-app.mjs",
  "healthUrl": "http://127.0.0.1:3000/api/health"
}
```

`state.json` must contain `version: 1`, an absolute `cwd` for the current release, and a 40-character lowercase Git commit `sha`. The PID record must contain a positive integer `pid` and its `/proc/<pid>/stat` start ticks as a decimal string. Process inspection compares the PID start time, real UID, executable, working directory, and exact Node entrypoint argument. Only after that match does it probe the loopback health route, requiring `readReady`, `writeReady`, and enabled, reachable, unblocked persistence. The reported SHA is a protected state assertion; artifact integrity and an independent served-release identity check remain to be built.

`preflight` always reports `CI_EVIDENCE_UNVERIFIED`, `WORKER_DRAIN_UNVERIFIED`, and `ACTIVATION_NOT_IMPLEMENTED`. These blockers are intentional until trusted GitHub evidence, job ownership and the activation engine exist. The [versioned evidence report assessor](../ops/validation-contract.json) checks the shape of a complete report against expected source/run metadata. Its `releaseArtifactSha256` field names the built release artifact, not the report archive. Independent verification of the downloaded report archive, GitHub API responses and a complete CI producer are still required.

The repository also contains an [exclusive deployment lock primitive](../ops/lock.mjs). It creates a protected lock directory atomically and rejects a second owner. Interrupted or tampered lock records remain locked for reviewed recovery; the code never removes a lock based only on elapsed time or PID. No activation path uses it yet.

An [artifact inventory verifier](../ops/artifact.mjs) hashes the exact regular-file tree, records modes and directories, and rejects hardlinks, symlinks, and environment files. Verification requires a separately trusted digest. It is not yet connected to an isolated build, immutable release publication, or the controller CLI.
