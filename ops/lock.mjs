import { randomUUID } from "node:crypto";
import { lstat, mkdir, open, readFile, rmdir, unlink } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

// An abandoned lock is intentionally permanent until reviewed recovery.
// Never infer a stale owner from PID or time: a live writer may still exist.
export async function acquireDeploymentLock(path, { ownerUid = 0, anchor = "/" } = {}) {
  const relation = relative(anchor, dirname(path));
  if (!isAbsolute(path) || !isAbsolute(anchor) || relation.startsWith("..") || isAbsolute(relation))
    throw new Error("UNPROTECTED_LOCK_PARENT");
  let parentPath = anchor;
  for (const part of ["", ...relation.split(sep).filter(Boolean)]) {
    if (part) parentPath = join(parentPath, part);
    const parent = await lstat(parentPath);
    if (!parent.isDirectory() || parent.isSymbolicLink() || (process.platform !== "win32" && (parent.mode & 0o022)) ||
        (ownerUid !== null && parent.uid !== ownerUid)) throw new Error("UNPROTECTED_LOCK_PARENT");
  }
  try { await mkdir(path, { mode: 0o700 }); }
  catch (error) { throw new Error(error.code === "EEXIST" ? "OPERATION_BUSY" : "LOCK_UNAVAILABLE"); }
  const directory = await lstat(path);
  const operationId = randomUUID();
  const ownerPath = join(path, "owner.json");
  try {
    const handle = await open(ownerPath, "wx", 0o600);
    try {
      await handle.writeFile(JSON.stringify({ version: 1, operationId, pid: process.pid }) + "\n");
      await handle.sync();
    } finally { await handle.close(); }
  } catch { throw new Error("LOCK_RECORD_FAILED"); }
  let released = false;
  const assertOwner = async () => {
    try {
      if (released) throw Error();
      const current = await lstat(path);
      const ownerInfo = await lstat(ownerPath);
      const owner = JSON.parse(await readFile(ownerPath, "utf8"));
      if (!current.isDirectory() || current.isSymbolicLink() || current.dev !== directory.dev || current.ino !== directory.ino ||
          !ownerInfo.isFile() || ownerInfo.isSymbolicLink() || ownerInfo.nlink !== 1 ||
          (ownerUid !== null && (current.uid !== ownerUid || ownerInfo.uid !== ownerUid)) ||
          owner.version !== 1 || owner.operationId !== operationId) throw Error();
    } catch { throw new Error("LOCK_OWNERSHIP_CHANGED"); }
  };
  return { operationId, assertOwner, async release() {
    try {
      await assertOwner();
      await unlink(ownerPath);
      await rmdir(path);
      released = true;
    } catch { throw new Error("LOCK_OWNERSHIP_CHANGED"); }
  } };
}
