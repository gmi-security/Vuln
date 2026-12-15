import { randomUUID } from "node:crypto";
import { chmod, lstat, mkdir, open, rename } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { calculateControllerBundleDigest, readControllerBundle } from "./controller-bundle.mjs";

async function protectedDirectory(path, anchor, ownerUid) {
  const relation = relative(anchor, path);
  if (!isAbsolute(path) || !isAbsolute(anchor) || relation.startsWith("..") || isAbsolute(relation))
    throw new Error("INSTALL_PARENT_UNPROTECTED");
  let current = anchor;
  for (const part of ["", ...relation.split(sep).filter(Boolean)]) {
    if (part) current = join(current, part);
    const info = await lstat(current);
    if (!info.isDirectory() || info.isSymbolicLink() ||
        (process.platform !== "win32" && (info.mode & 0o022)) ||
        (ownerUid !== null && info.uid !== ownerUid)) throw new Error("INSTALL_PARENT_UNPROTECTED");
  }
}

async function syncDirectory(path) {
  if (process.platform !== "linux") return;
  const handle = await open(path, "r");
  try { await handle.sync(); } finally { await handle.close(); }
}

// Publication only. Activation and operator command installation are separate reviewed operations.
export async function publishControllerBundle({ sourceRoot, destinationParent, reviewedSha256,
  anchor = "/", ownerUid = 0 } = {}) {
  await protectedDirectory(destinationParent, anchor, ownerUid);
  const files = await readControllerBundle(sourceRoot, reviewedSha256);
  const destination = join(destinationParent, reviewedSha256);
  try { await mkdir(destination, { mode: 0o700 }); await syncDirectory(destinationParent); }
  catch { throw new Error("INSTALL_VERSION_EXISTS"); }
  for (const { path, bytes } of files) {
    const target = join(destination, ...path.split("/"));
    const parts = path.split("/").slice(0, -1);
    let directory = destination;
    for (const part of parts) {
      directory = join(directory, part);
      try { await mkdir(directory, { mode: 0o700 }); await syncDirectory(dirname(directory)); }
      catch (error) { if (error.code !== "EEXIST") throw error; }
      await protectedDirectory(directory, destination, ownerUid);
    }
    const handle = await open(target, "wx", 0o600);
    try { await handle.writeFile(bytes); await handle.sync(); }
    finally { await handle.close(); }
    const info = await lstat(target);
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1 ||
        (ownerUid !== null && info.uid !== ownerUid) ||
        (process.platform !== "win32" && (info.mode & 0o077))) throw new Error("INSTALL_WRITE_UNVERIFIED");
    await syncDirectory(dirname(target));
  }
  await syncDirectory(destination);
  await syncDirectory(destinationParent);
  if (await calculateControllerBundleDigest(destination) !== reviewedSha256)
    throw new Error("INSTALL_WRITE_UNVERIFIED");
  return { ok: true, code: "CONTROLLER_BUNDLE_PUBLISHED", path: destination, digest: reviewedSha256 };
}

export async function installOperatorCommand({ versionPath, commandPath, nodeExecutable, reviewedSha256,
  anchor = "/", ownerUid = 0 } = {}) {
  if (!/^[a-f0-9]{64}$/.test(reviewedSha256 ?? "") ||
      !isAbsolute(versionPath ?? "") || !isAbsolute(commandPath ?? "") ||
      !isAbsolute(nodeExecutable ?? "") || !/^[^\s'"`$\\]+$/.test(nodeExecutable))
    throw new Error("INSTALL_INPUT_INVALID");
  await protectedDirectory(versionPath, anchor, ownerUid);
  await protectedDirectory(dirname(commandPath), anchor, ownerUid);
  if (await calculateControllerBundleDigest(versionPath) !== reviewedSha256)
    throw new Error("BUNDLE_DIGEST_MISMATCH");
  const nodeInfo = await lstat(nodeExecutable);
  if (!nodeInfo.isFile() || nodeInfo.isSymbolicLink() ||
      (ownerUid !== null && nodeInfo.uid !== ownerUid) || !(nodeInfo.mode & 0o100))
    throw new Error("NODE_EXECUTABLE_UNTRUSTED");
  try {
    const current = await lstat(commandPath);
    if (!current.isFile() || current.isSymbolicLink() || current.nlink !== 1 ||
        (ownerUid !== null && current.uid !== ownerUid) ||
        (process.platform !== "win32" && (current.mode & 0o077)))
      throw new Error("INSTALL_COMMAND_UNPROTECTED");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const temporary = join(dirname(commandPath), `.vuln-${randomUUID()}`);
  const launcher = `#!${nodeExecutable}\nimport(${JSON.stringify(pathToFileURL(join(versionPath, "ops/vuln.mjs")).href)});\n`;
  const handle = await open(temporary, "wx", 0o500);
  try { await handle.writeFile(launcher); await handle.sync(); }
  finally { await handle.close(); }
  await chmod(temporary, 0o500);
  await rename(temporary, commandPath);
  await syncDirectory(dirname(commandPath));
  return { ok: true, code: "CONTROLLER_COMMAND_INSTALLED", digest: reviewedSha256 };
}
