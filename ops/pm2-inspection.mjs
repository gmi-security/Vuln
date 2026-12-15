import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { readFile, readdir, readlink } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

const run = promisify(execFile);
const fail = code => ({ ok: false, code });
const validPid = value => Number.isSafeInteger(value) && value > 0;
const parseEntries = buffer => Object.fromEntries(buffer.toString("utf8").split("\0")
  .filter(Boolean).map(entry => { const separator = entry.indexOf("="); return separator < 1 ? [entry, ""] :
    [entry.slice(0, separator), entry.slice(separator + 1)]; }));
const bool = (env, key) => env[key] === "true" ? true : env[key] === "false" ? false : null;
async function startTicks(record) {
  const stat = await readFile(join(record.base, "stat"), "utf8");
  const end = stat.lastIndexOf(") ");
  const fields = end < 0 ? [] : stat.slice(end + 2).trim().split(/\s+/);
  const pid = Number(stat.slice(0, stat.indexOf(" ")));
  if (pid !== record.pid || !/^\d+$/.test(fields[19] ?? "")) throw new Error("PROCESS_RECORD_INVALID");
  return fields[19];
}

export async function systemdServiceOutput(unit) {
  const { stdout } = await run("systemctl", ["show", "--no-pager", "--property=ActiveState", "--property=MainPID", unit],
    { timeout: 3000, maxBuffer: 4096, windowsHide: true });
  return stdout;
}

export async function inspectPm2Service(config, { procRoot = "/proc", serviceOutput = systemdServiceOutput,
  readLink = readlink } = {}) {
  if (!/^[A-Za-z0-9_.@-]+\.service$/.test(config?.serviceUnit ?? "") ||
      !Number.isSafeInteger(config?.runtimeUid) || config.runtimeUid < 0 ||
      !isAbsolute(config.nodeExecutable ?? "") || config.entrypoint !== "scripts/start-app.mjs")
    return fail("PM2_CONFIG_INVALID");
  let output;
  try { output = await serviceOutput(config.serviceUnit); }
  catch { return fail("SERVICE_UNAVAILABLE"); }
  const lines = Object.fromEntries(output.split(/\r?\n/).filter(Boolean).map(line => line.split("=", 2)));
  const daemonPid = Number(lines.MainPID);
  if (lines.ActiveState !== "active" || !validPid(daemonPid)) return fail("SERVICE_INACTIVE");
  const records = new Map();
  try {
    for (const name of await readdir(procRoot)) {
      if (!/^\d+$/.test(name)) continue;
      const base = join(procRoot, name);
      let status;
      try { status = await readFile(join(base, "status"), "utf8"); }
      catch (error) { if (["ENOENT", "ESRCH"].includes(error.code)) continue; throw error; }
      const pid = Number(status.match(/^Pid:\s+(\d+)/m)?.[1]);
      const parent = Number(status.match(/^PPid:\s+(\d+)/m)?.[1]);
      const uid = Number(status.match(/^Uid:\s+(\d+)/m)?.[1]);
      if (!validPid(pid) || !Number.isSafeInteger(parent) || !Number.isSafeInteger(uid)) return fail("PROCESS_RECORD_INVALID");
      const record = { pid, parent, uid, base };
      try { record.startTicks = await startTicks(record); }
      catch (error) { if (["ENOENT", "ESRCH"].includes(error.code)) continue; throw error; }
      records.set(pid, record);
    }
    const daemon = records.get(daemonPid);
    if (!daemon) return fail("DAEMON_UNAVAILABLE");
    const daemonCommand = (await readFile(join(daemon.base, "cmdline"))).toString("utf8");
    if (daemon.uid !== config.runtimeUid || !/^PM2 v\d+\.\d+\.\d+: God Daemon/.test(daemonCommand))
      return fail("DAEMON_IDENTITY_MISMATCH");
    const descendants = new Set([daemonPid]);
    for (let changed = true; changed;) {
      changed = false;
      for (const record of records.values()) if (!descendants.has(record.pid) && descendants.has(record.parent)) {
        descendants.add(record.pid); changed = true;
      }
    }
    const candidates = [];
    for (const pid of descendants) {
      if (pid === daemonPid) continue;
      const record = records.get(pid);
      const args = (await readFile(join(record.base, "cmdline"))).toString("utf8").split("\0").filter(Boolean);
      if (args.some(arg => arg.endsWith("start-app.mjs"))) candidates.push(record);
    }
    if (candidates.length !== 1) return fail("SUPERVISOR_AMBIGUOUS");
    const supervisor = candidates[0];
    const cwd = await readLink(join(supervisor.base, "cwd"));
    const executable = await readLink(join(supervisor.base, "exe"));
    const expectedEntrypoint = join(cwd, config.entrypoint);
    const supervisorArgs = (await readFile(join(supervisor.base, "cmdline"))).toString("utf8").split("\0").filter(Boolean);
    if (supervisor.uid !== config.runtimeUid || executable !== config.nodeExecutable ||
        !supervisorArgs.includes(expectedEntrypoint)) return fail("SUPERVISOR_IDENTITY_MISMATCH");
    const roles = {};
    let workerEnvironment;
    for (const record of records.values()) {
      if (record.parent !== supervisor.pid) continue;
      const childCwd = await readLink(join(record.base, "cwd"));
      const childExe = await readLink(join(record.base, "exe"));
      const args = (await readFile(join(record.base, "cmdline"))).toString("utf8").split("\0").filter(Boolean);
      if (record.uid !== config.runtimeUid || childCwd !== cwd || childExe !== config.nodeExecutable ||
          !args.includes(join(cwd, "scripts", "runtime-server.mjs"))) return fail("CHILD_IDENTITY_MISMATCH");
      const childEnvironment = parseEntries(await readFile(join(record.base, "environ")));
      const role = childEnvironment.VULN_RUNTIME_ROLE;
      if (!["worker", "web", "summary", "reporting"].includes(role) || roles[role]) return fail("CHILD_ROLE_INVALID");
      roles[role] = record.pid;
      if (role === "worker") workerEnvironment = childEnvironment;
    }
    const environment = workerEnvironment ?? {};
    const schedulerDisabled = bool(environment, "VULN_DISABLE_SCHEDULER");
    const runtime = { split: bool(environment, "VULN_RUNTIME_SPLIT"),
      sql: environment.VULN_PLATFORM_STORE === "sql" ? true : environment.VULN_PLATFORM_STORE ? false : null,
      schedulerEnabled: schedulerDisabled === null ? null : !schedulerDisabled,
      summaryWorkerEnabled: bool(environment, "VULN_SPOTLIGHT_SUMMARY_WORKER_ENABLED"),
      reportingWorkerEnabled: bool(environment, "VULN_REPORTING_WORKER_ENABLED") };
    if (runtime.split !== true || runtime.sql !== true || runtime.schedulerEnabled === null ||
        !roles.worker || !roles.web || (runtime.summaryWorkerEnabled === true && !roles.summary) ||
        (runtime.reportingWorkerEnabled === true && !roles.reporting)) return fail("RUNTIME_TOPOLOGY_UNVERIFIED");
    for (const pid of [daemonPid, supervisor.pid, ...Object.values(roles)]) {
      const record = records.get(pid);
      if (await startTicks(record) !== record.startTicks) return fail("PROCESS_IDENTITY_MISMATCH");
    }
    return { ok: true, code: "PM2_TOPOLOGY_MATCH", daemonPid, supervisorPid: supervisor.pid,
      serviceUid: daemon.uid, cwd, runtime, roles };
  } catch { return fail("PM2_INSPECTION_FAILED"); }
}
