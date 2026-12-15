import { availableParallelism, arch, cpus } from "node:os";
import { readFile, readdir, statfs } from "node:fs/promises";
import { join, relative, isAbsolute } from "node:path";

const MiB = 1024 * 1024;
const refuse = () => { throw new Error("RESOURCE_OBSERVATION_INVALID"); };
const integer = value => Number.isSafeInteger(value) && value >= 0;
const kib = (text, key) => {
  const value = text.match(new RegExp(`^${key}:\\s+(\\d+) kB$`, "m"))?.[1];
  if (value === undefined) refuse();
  return Number(value) / 1024;
};
const bytesMiB = (value, roundUp = false) => {
  if (value === "max") return null;
  if (!/^\d+$/.test(value?.trim() ?? "")) refuse();
  const bytes = BigInt(value.trim());
  const amount = Number((bytes + (roundUp ? BigInt(MiB - 1) : 0n)) / BigInt(MiB));
  if (!Number.isSafeInteger(amount)) refuse();
  return amount;
};
async function optional(path) {
  try { return (await readFile(path, "utf8")).trim(); }
  catch (error) { if (error.code === "ENOENT") return null; throw error; }
}
function cpusetCount(value) {
  if (!value) return null;
  const members = new Set();
  for (const part of value.split(",")) {
    const match = part.match(/^(\d+)(?:-(\d+))?$/);
    if (!match || Number(match[2] ?? match[1]) < Number(match[1])) refuse();
    const start = Number(match[1]), end = Number(match[2] ?? match[1]);
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end - start > 65536) refuse();
    for (let cpu = start; cpu <= end; cpu++) members.add(cpu);
  }
  return members.size;
}

export async function observeResources({ procRoot = "/proc", cgroupRoot = "/sys/fs/cgroup", filesystemPath,
  rootPid, hostCpuCount = cpus().length, affinityCpuCount = availableParallelism(), architecture = arch(),
  filesystemStats = path => statfs(path, { bigint: true }) } = {}) {
  if (!Number.isSafeInteger(rootPid) || rootPid < 1 || !filesystemPath || !integer(hostCpuCount) || !integer(affinityCpuCount)) refuse();
  const [meminfo, membership, bootIdText, fs] = await Promise.all([
    readFile(join(procRoot, "meminfo"), "utf8"), readFile(join(procRoot, "self", "cgroup"), "utf8"),
    readFile(join(procRoot, "sys", "kernel", "random", "boot_id"), "utf8"),
    filesystemStats(filesystemPath),
  ]);
  const bootId = bootIdText.trim();
  if (!/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(bootId)) refuse();
  const member = membership.match(/^0::(\/[^\n]*)$/m)?.[1];
  if (!member) refuse();
  const group = join(cgroupRoot, member.slice(1));
  const rel = relative(cgroupRoot, group);
  if (rel.startsWith("..") || isAbsolute(rel)) refuse();
  const hostTotal = kib(meminfo, "MemTotal"), hostAvailable = kib(meminfo, "MemAvailable");
  const swapTotal = kib(meminfo, "SwapTotal"), swapFree = kib(meminfo, "SwapFree");
  let effectiveCpu = Math.min(hostCpuCount, affinityCpuCount);
  let effectiveTotal = hostTotal, effectiveAvailable = hostAvailable;
  let swapEffectiveTotal = swapTotal, swapAvailable = swapFree;
  const parts = rel ? rel.split(/[\\/]/).filter(Boolean) : [];
  for (let index = 0; index <= parts.length; index++) {
    const ancestor = join(cgroupRoot, ...parts.slice(0, index));
    const [cpuMax, cpuset, memoryMax, memoryCurrent, swapMax, swapCurrent] = await Promise.all([
      optional(join(ancestor, "cpu.max")), optional(join(ancestor, "cpuset.cpus.effective")),
      optional(join(ancestor, "memory.max")), optional(join(ancestor, "memory.current")),
      optional(join(ancestor, "memory.swap.max")), optional(join(ancestor, "memory.swap.current")),
    ]);
    effectiveCpu = Math.min(effectiveCpu, cpusetCount(cpuset) ?? Infinity);
    if (cpuMax && !/^max(?: \d+)?$/.test(cpuMax)) {
      const match = cpuMax.match(/^(\d+) (\d+)$/);
      if (!match || Number(match[2]) < 1) refuse();
      effectiveCpu = Math.min(effectiveCpu, Math.max(1, Math.floor(Number(match[1]) / Number(match[2]))));
    }
    const maxMem = memoryMax === null ? null : bytesMiB(memoryMax);
    const usedMem = memoryCurrent === null ? null : bytesMiB(memoryCurrent, true);
    if (maxMem !== null && usedMem === null) refuse();
    if (maxMem !== null) {
      effectiveTotal = Math.min(effectiveTotal, maxMem);
      effectiveAvailable = Math.min(effectiveAvailable, Math.max(0, maxMem - usedMem));
    }
    const maxSwap = swapMax === null ? null : bytesMiB(swapMax);
    const usedSwap = swapCurrent === null ? null : bytesMiB(swapCurrent, true);
    if (maxSwap !== null && usedSwap === null) refuse();
    if (maxSwap !== null) {
      swapEffectiveTotal = Math.min(swapEffectiveTotal, maxSwap);
      swapAvailable = Math.min(swapAvailable, Math.max(0, maxSwap - usedSwap));
    }
  }
  if (!integer(effectiveCpu) || effectiveCpu < 1) refuse();
  const scale = BigInt(fs.bsize) * BigInt(fs.blocks), free = BigInt(fs.bsize) * BigInt(fs.bavail);
  const storageMiB = { total: Number(scale / BigInt(MiB)), available: Number(free / BigInt(MiB)) };
  if (!integer(storageMiB.total) || !integer(storageMiB.available)) refuse();
  const processes = new Map();
  for (const name of await readdir(procRoot)) {
    if (!/^\d+$/.test(name)) continue;
    let status;
    try { status = await readFile(join(procRoot, name, "status"), "utf8"); }
    catch (error) { if (error.code === "ENOENT" || error.code === "ESRCH") continue; throw error; }
    const pid = Number(status.match(/^Pid:\s+(\d+)/m)?.[1]);
    const ppid = Number(status.match(/^PPid:\s+(\d+)/m)?.[1]);
    const measuredRss = status.match(/^VmRSS:\s+(\d+) kB$/m)?.[1];
    const rss = measuredRss === undefined ? null : Number(measuredRss) / 1024;
    if (!integer(pid) || !integer(ppid) || (rss !== null && !Number.isFinite(rss))) refuse();
    processes.set(pid, { ppid, rss });
  }
  if (!processes.has(rootPid)) refuse();
  const members = new Set([rootPid]);
  for (let changed = true; changed;) {
    changed = false;
    for (const [pid, info] of processes) if (!members.has(pid) && members.has(info.ppid)) { members.add(pid); changed = true; }
  }
  if ([...members].some(pid => processes.get(pid).rss === null)) refuse();
  const runtimeRss = [...members].reduce((sum, pid) => sum + processes.get(pid).rss, 0);
  return { bootId, architecture, cpu: { host: hostCpuCount, effective: effectiveCpu },
    memoryMiB: { hostTotal, hostAvailable, effectiveTotal, effectiveAvailable },
    swapMiB: { hostTotal: swapTotal, hostAvailable: swapFree,
      effectiveTotal: swapEffectiveTotal, effectiveAvailable: swapAvailable }, storageMiB,
    runtime: { processCount: members.size, rssMiB: runtimeRss } };
}

export function assessResources(snapshot, policy, { artifactArchitecture } = {}) {
  const fail = code => ({ ok: false, code });
  const fields = ["minCpu", "runtimeCpuReserve", "maxBuildWorkers", "buildMemoryMiB", "hydrationMemoryMiB",
    "runtimeGrowthMiB", "memoryReserveMiB", "buildDiskMiB", "rollbackDiskMiB", "diskReserveMiB"];
  const heapFields = ["web", "worker", "summary", "build"];
  if (policy?.version !== 1 || fields.some(key => !integer(policy[key])) || policy.minCpu < 1 ||
      policy.maxBuildWorkers < 1 || policy.buildMemoryMiB < 1 || !policy.nodeHeapMiB ||
      Object.keys(policy.nodeHeapMiB).length !== heapFields.length ||
      heapFields.some(key => !integer(policy.nodeHeapMiB[key]) || policy.nodeHeapMiB[key] < 1))
    return fail("RESOURCE_POLICY_INVALID");
  if (!snapshot || !integer(snapshot.cpu?.effective) || !integer(snapshot.memoryMiB?.effectiveTotal) ||
      !integer(snapshot.memoryMiB?.effectiveAvailable) || !integer(snapshot.storageMiB?.available) ||
      !integer(snapshot.runtime?.processCount) || !Number.isFinite(snapshot.runtime?.rssMiB))
    return fail("RESOURCE_OBSERVATION_INVALID");
  if (!artifactArchitecture) return fail("ARTIFACT_ARCHITECTURE_UNVERIFIED");
  if (snapshot.architecture !== artifactArchitecture) return fail("ARCHITECTURE_CHANGED");
  if (snapshot.cpu.effective < policy.minCpu || snapshot.cpu.effective <= policy.runtimeCpuReserve) return fail("INSUFFICIENT_CPU");
  const memoryBaseMiB = policy.hydrationMemoryMiB + policy.runtimeGrowthMiB + policy.memoryReserveMiB;
  const requiredMemoryMiB = policy.buildMemoryMiB + memoryBaseMiB;
  const requiredDiskMiB = policy.buildDiskMiB + policy.rollbackDiskMiB + policy.diskReserveMiB;
  if (snapshot.memoryMiB.effectiveAvailable < requiredMemoryMiB) return fail("INSUFFICIENT_MEMORY");
  if (snapshot.storageMiB.available < requiredDiskMiB) return fail("INSUFFICIENT_STORAGE");
  const heaps = Object.values(policy.nodeHeapMiB).reduce((sum, value) => sum + value, 0);
  if (policy.nodeHeapMiB.build > policy.buildMemoryMiB ||
      heaps + policy.memoryReserveMiB > snapshot.memoryMiB.effectiveTotal ||
      heaps + policy.memoryReserveMiB > snapshot.memoryMiB.effectiveAvailable) return fail("NODE_HEAP_EXCEEDS_CAPACITY");
  const memoryWorkers = Math.floor((snapshot.memoryMiB.effectiveAvailable - memoryBaseMiB) / policy.buildMemoryMiB);
  const buildConcurrency = Math.min(policy.maxBuildWorkers, snapshot.cpu.effective - policy.runtimeCpuReserve, memoryWorkers);
  return { ok: true, code: "RESOURCES_READY",
    buildConcurrency, requiredMemoryMiB: memoryBaseMiB + buildConcurrency * policy.buildMemoryMiB, requiredDiskMiB };
}

export function compareCapacity(previous, current) {
  if (!previous) return [];
  const changed = [];
  if (previous.bootId && previous.bootId !== current.bootId) changed.push("HOST_REBOOTED");
  if (previous.architecture !== current.architecture) changed.push("CPU_ARCHITECTURE_CHANGED");
  if (previous.cpu?.host !== current.cpu?.host || previous.cpu?.effective !== current.cpu?.effective) changed.push("CPU_CAPACITY_CHANGED");
  if (previous.memoryMiB?.effectiveTotal !== current.memoryMiB?.effectiveTotal) changed.push("MEMORY_CAPACITY_CHANGED");
  if (previous.swapMiB?.effectiveTotal !== current.swapMiB?.effectiveTotal) changed.push("SWAP_CAPACITY_CHANGED");
  if (previous.storageMiB?.total !== current.storageMiB?.total) changed.push("STORAGE_CAPACITY_CHANGED");
  return changed;
}
