import { constants } from "node:fs";
import { lstat, open, readFile, readlink } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";

const fail = code => ({ ok: false, code });
const secure = (stat, uid, file = false) => stat.uid === uid && !(stat.mode & 0o022) &&
  !stat.isSymbolicLink() && (file ? stat.isFile() && stat.nlink === 1 && stat.size <= 65_536 : stat.isDirectory());

export async function readProtectedJson(path, { anchor = "/", ownerUid = 0 } = {}) {
  try {
    if (!isAbsolute(path) || relative(anchor, path).startsWith("..") || isAbsolute(relative(anchor, path))) throw Error();
    let current = anchor;
    if (!secure(await lstat(current), ownerUid)) throw Error();
    const pieces = relative(anchor, path).split(sep);
    for (const part of pieces.slice(0, -1)) {
      if (!part || part === "." || part === "..") throw Error();
      current = join(current, part);
      if (!secure(await lstat(current), ownerUid)) throw Error();
    }
    const info = await lstat(path);
    if (!secure(info, ownerUid, true)) throw Error();
    const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    try {
      const again = await handle.stat();
      if (!secure(again, ownerUid, true) || again.dev !== info.dev || again.ino !== info.ino) throw Error();
      return JSON.parse(await handle.readFile("utf8"));
    } finally { await handle.close(); }
  } catch { throw new Error("UNPROTECTED_FILE"); }
}

export function parseControllerConfig(value) {
  const keys = ["version", "stateFile", "pidFile", "runtimeUid", "nodeExecutable", "entrypoint", "healthUrl"];
  try {
    if (!value || typeof value !== "object" || Array.isArray(value) ||
        Object.keys(value).length !== keys.length || keys.some(key => !Object.hasOwn(value, key)) ||
        value.version !== 1 || !Number.isSafeInteger(value.runtimeUid) || value.runtimeUid < 1 ||
        ![value.stateFile, value.pidFile, value.nodeExecutable].every(path => typeof path === "string" && isAbsolute(path)) ||
        value.entrypoint !== "scripts/start-app.mjs") throw Error();
    const url = new URL(value.healthUrl);
    if (url.protocol !== "http:" || !["127.0.0.1", "[::1]"].includes(url.hostname) ||
        url.pathname !== "/api/health" || url.search || url.hash || url.username || url.password) throw Error();
    return value;
  } catch { throw new Error("INVALID_CONFIG"); }
}

export async function inspectProcess(config, state, pidRecord, { procRoot = "/proc", readLink = readlink } = {}) {
  if (!Number.isSafeInteger(pidRecord?.pid) || pidRecord.pid < 1 || !/^\d+$/.test(pidRecord.startTicks ?? "") ||
      !state || state.version !== 1 || !isAbsolute(state.cwd) || !/^[a-f0-9]{40}$/.test(state.sha ?? "")) return fail("PROCESS_RECORD_INVALID");
  const base = join(procRoot, String(pidRecord.pid));
  try {
    const [stat, status, cmdline, cwd, executable] = await Promise.all([
      readFile(join(base, "stat"), "utf8"), readFile(join(base, "status"), "utf8"),
      readFile(join(base, "cmdline")), readLink(join(base, "cwd")), readLink(join(base, "exe")),
    ]);
    const end = stat.lastIndexOf(") ");
    const fields = end < 0 ? [] : stat.slice(end + 2).trim().split(/\s+/);
    const uid = status.match(/^Uid:\s+(\d+)/m)?.[1];
    const args = cmdline.toString("utf8").split("\0").filter(Boolean);
    const entrypoint = join(state.cwd, config.entrypoint);
    if (fields[19] !== pidRecord.startTicks || uid !== String(config.runtimeUid) ||
        cwd !== state.cwd || executable !== config.nodeExecutable || args[1] !== entrypoint)
      return fail("PROCESS_IDENTITY_MISMATCH");
    return { ok: true, code: "PROCESS_MATCH" };
  } catch { return fail("PROCESS_UNAVAILABLE"); }
}
