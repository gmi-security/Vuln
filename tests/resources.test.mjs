import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { observeResources, assessResources, compareCapacity } from "../ops/resources.mjs";

const MiB = 1024 * 1024;
const policy = { version: 1, minCpu: 2, runtimeCpuReserve: 2, maxBuildWorkers: 8,
  buildMemoryMiB: 2048, hydrationMemoryMiB: 1024, runtimeGrowthMiB: 512, memoryReserveMiB: 512,
  buildDiskMiB: 4096, rollbackDiskMiB: 4096, diskReserveMiB: 1024,
  nodeHeapMiB: { web: 1024, worker: 2048, summary: 512, build: 1024 } };

test("resource observation respects cgroup limits and sums the full runtime process tree", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-resources-"));
  try {
    const proc = join(root, "proc"), cgroup = join(root, "cgroup");
    await mkdir(join(proc, "self"), { recursive: true });
    await mkdir(join(proc, "sys", "kernel", "random"), { recursive: true });
    await writeFile(join(proc, "sys", "kernel", "random", "boot_id"), "11111111-1111-4111-8111-111111111111\n");
    await mkdir(cgroup);
    await writeFile(join(proc, "meminfo"), "MemTotal: 33554432 kB\nMemAvailable: 16777216 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n");
    await writeFile(join(proc, "self", "cgroup"), "0::/\n");
    await writeFile(join(cgroup, "cpu.max"), "400000 100000\n");
    await writeFile(join(cgroup, "cpuset.cpus.effective"), "0-7\n");
    await writeFile(join(cgroup, "memory.max"), String(8192 * MiB));
    await writeFile(join(cgroup, "memory.current"), String(2048 * MiB));
    await writeFile(join(cgroup, "memory.swap.max"), "max\n");
    await writeFile(join(cgroup, "memory.swap.current"), "0\n");
    for (const [pid, ppid, rss] of [[100, 1, 100], [101, 100, 200], [102, 101, 300], [200, 1, 500]]) {
      await mkdir(join(proc, String(pid)));
      await writeFile(join(proc, String(pid), "status"), `Name:\tnode\nPid:\t${pid}\nPPid:\t${ppid}\nVmRSS:\t${rss * 1024} kB\n`);
    }
    const snapshot = await observeResources({ procRoot: proc, cgroupRoot: cgroup, filesystemPath: root,
      rootPid: 100, hostCpuCount: 8, affinityCpuCount: 8, architecture: "x64",
      filesystemStats: async () => ({ bsize: 1024n, blocks: 100000n * 1024n, bavail: 20000n * 1024n }) });
    assert.deepEqual(snapshot.cpu, { host: 8, effective: 4 });
    assert.equal(snapshot.bootId, "11111111-1111-4111-8111-111111111111");
    assert.deepEqual(snapshot.memoryMiB, { hostTotal: 32768, hostAvailable: 16384, effectiveTotal: 8192, effectiveAvailable: 6144 });
    assert.deepEqual(snapshot.swapMiB, { hostTotal: 0, hostAvailable: 0, effectiveTotal: 0, effectiveAvailable: 0 });
    assert.deepEqual(snapshot.runtime, { processCount: 3, rssMiB: 600 });
    assert.deepEqual(snapshot.storageMiB, { total: 100000, available: 20000 });
    assert.deepEqual(assessResources(snapshot, policy, { artifactArchitecture: "x64" }),
      { ok: true, code: "RESOURCES_READY", buildConcurrency: 2, requiredMemoryMiB: 6144, requiredDiskMiB: 9216 });
    await mkdir(join(cgroup, "limited", "child"), { recursive: true });
    await writeFile(join(proc, "self", "cgroup"), "0::/limited/child\n");
    await writeFile(join(cgroup, "limited", "cpu.max"), "200000 100000\n");
    await writeFile(join(cgroup, "limited", "memory.max"), String(4096 * MiB));
    await writeFile(join(cgroup, "limited", "memory.current"), String(1024 * MiB));
    await writeFile(join(cgroup, "limited", "child", "cpu.max"), "max 100000\n");
    await writeFile(join(cgroup, "limited", "child", "memory.max"), "max\n");
    await writeFile(join(cgroup, "limited", "child", "memory.current"), String(512 * MiB));
    const nested = await observeResources({ procRoot: proc, cgroupRoot: cgroup, filesystemPath: root,
      rootPid: 100, hostCpuCount: 8, affinityCpuCount: 8, architecture: "x64",
      filesystemStats: async () => ({ bsize: 1024n, blocks: 100000n * 1024n, bavail: 20000n * 1024n }) });
    assert.equal(nested.cpu.effective, 2);
    assert.equal(nested.memoryMiB.effectiveAvailable, 3072);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("upsizing, downsizing, insufficient headroom and architecture drift are explicit", () => {
  const baseline = { architecture: "x64", cpu: { host: 8, effective: 8 },
    memoryMiB: { effectiveTotal: 32768, effectiveAvailable: 16000 }, storageMiB: { total: 100000, available: 20000 },
    runtime: { processCount: 3, rssMiB: 12000 } };
  assert.deepEqual(compareCapacity(baseline, { ...baseline, cpu: { host: 16, effective: 16 } }), ["CPU_CAPACITY_CHANGED"]);
  assert.deepEqual(compareCapacity({ ...baseline, bootId: "old" }, { ...baseline, bootId: "new" }), ["HOST_REBOOTED"]);
  assert.deepEqual(compareCapacity(baseline, { ...baseline, memoryMiB: { ...baseline.memoryMiB, effectiveTotal: 8192 } }), ["MEMORY_CAPACITY_CHANGED"]);
  assert.deepEqual(compareCapacity({ ...baseline, swapMiB: { effectiveTotal: 0 } },
    { ...baseline, swapMiB: { effectiveTotal: 8192 } }), ["SWAP_CAPACITY_CHANGED"]);
  assert.equal(assessResources({ ...baseline, memoryMiB: { ...baseline.memoryMiB, effectiveAvailable: 1024 } }, policy,
    { artifactArchitecture: "x64" }).code, "INSUFFICIENT_MEMORY");
  assert.equal(assessResources({ ...baseline, storageMiB: { ...baseline.storageMiB, available: 5000 } }, policy,
    { artifactArchitecture: "x64" }).code, "INSUFFICIENT_STORAGE");
  assert.equal(assessResources({ ...baseline, architecture: "arm64" }, policy,
    { artifactArchitecture: "x64" }).code, "ARCHITECTURE_CHANGED");
  const constrained = { ...baseline, memoryMiB: { ...baseline.memoryMiB, effectiveAvailable: 6200 } };
  assert.equal(assessResources(constrained, policy, { artifactArchitecture: "x64" }).buildConcurrency, 2);
  assert.equal(assessResources({ ...constrained, cpu: { host: 32, effective: 16 } }, policy,
    { artifactArchitecture: "x64" }).buildConcurrency, 2);
});

test("invalid thresholds and impossible Node heap budgets fail closed", () => {
  const snapshot = { architecture: "x64", cpu: { host: 8, effective: 4 },
    memoryMiB: { effectiveTotal: 8192, effectiveAvailable: 6144 }, storageMiB: { total: 100000, available: 20000 },
    runtime: { processCount: 3, rssMiB: 600 } };
  assert.equal(assessResources(snapshot, { ...policy, buildMemoryMiB: -1 }, { artifactArchitecture: "x64" }).code, "RESOURCE_POLICY_INVALID");
  assert.equal(assessResources(snapshot, { ...policy, nodeHeapMiB: { ...policy.nodeHeapMiB, extra: "1" } },
    { artifactArchitecture: "x64" }).code, "RESOURCE_POLICY_INVALID");
  assert.equal(assessResources(snapshot, { ...policy, nodeHeapMiB: { ...policy.nodeHeapMiB, worker: 8000 } },
    { artifactArchitecture: "x64" }).code, "NODE_HEAP_EXCEEDS_CAPACITY");
  assert.equal(assessResources({ ...snapshot, memoryMiB: { effectiveTotal: 32768, effectiveAvailable: 4096 } },
    policy, { artifactArchitecture: "x64" }).code, "NODE_HEAP_EXCEEDS_CAPACITY");
  assert.equal(assessResources(snapshot, { ...policy, nodeHeapMiB: { ...policy.nodeHeapMiB, build: 3000 } },
    { artifactArchitecture: "x64" }).code, "NODE_HEAP_EXCEEDS_CAPACITY");
  assert.equal(assessResources(snapshot, policy).code, "ARTIFACT_ARCHITECTURE_UNVERIFIED");
});

test("a missing RSS measurement in the selected process tree fails closed", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-resources-"));
  try {
    const proc = join(root, "proc"), cgroup = join(root, "cgroup");
    await mkdir(join(proc, "self"), { recursive: true });
    await mkdir(join(proc, "sys", "kernel", "random"), { recursive: true });
    await writeFile(join(proc, "sys", "kernel", "random", "boot_id"), "11111111-1111-4111-8111-111111111111\n");
    await mkdir(join(proc, "100"));
    await mkdir(cgroup);
    await writeFile(join(proc, "meminfo"), "MemTotal: 8192 kB\nMemAvailable: 4096 kB\nSwapTotal: 0 kB\nSwapFree: 0 kB\n");
    await writeFile(join(proc, "self", "cgroup"), "0::/\n");
    await writeFile(join(proc, "100", "status"), "Pid:\t100\nPPid:\t1\n");
    await assert.rejects(() => observeResources({ procRoot: proc, cgroupRoot: cgroup, filesystemPath: root,
      rootPid: 100, hostCpuCount: 2, affinityCpuCount: 2, architecture: "x64",
      filesystemStats: async () => ({ bsize: 1024n, blocks: 100000n, bavail: 50000n }) }), /RESOURCE_OBSERVATION_INVALID/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
