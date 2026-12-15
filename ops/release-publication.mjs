import { randomUUID, createHash } from "node:crypto";
import { constants } from "node:fs";
import { chmod, lstat, mkdir, open, rename } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";
import { createArtifactManifest, verifyArtifact } from "./artifact.mjs";

async function protectedParent(path, anchor, ownerUid) {
  const relation = relative(anchor, path);
  if (!isAbsolute(path) || !isAbsolute(anchor) || relation.startsWith("..") || isAbsolute(relation))
    throw new Error("RELEASE_PARENT_UNPROTECTED");
  let current = anchor;
  for (const part of ["", ...relation.split(sep).filter(Boolean)]) {
    if (part) current = join(current, part);
    const info = await lstat(current);
    if (!info.isDirectory() || info.isSymbolicLink() ||
        (process.platform !== "win32" && (info.mode & 0o022)) ||
        (ownerUid !== null && info.uid !== ownerUid)) throw new Error("RELEASE_PARENT_UNPROTECTED");
  }
}

async function syncDirectory(path) {
  if (process.platform !== "linux") return;
  const directory = await open(path, "r");
  try { await directory.sync(); } finally { await directory.close(); }
}

async function copyVerifiedFile(source, target, expected) {
  const input = await open(source, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await input.stat();
    if (!before.isFile() || before.nlink !== 1 || before.size !== expected.size ||
        (before.mode & 0o777) !== expected.mode) throw new Error("RELEASE_SOURCE_CHANGED");
    const output = await open(target, "wx", 0o600);
    try {
      const hash = createHash("sha256");
      for await (const chunk of input.createReadStream({ autoClose: false })) {
        hash.update(chunk);
        let offset = 0;
        while (offset < chunk.length) {
          const { bytesWritten } = await output.write(chunk, offset, chunk.length - offset);
          if (bytesWritten < 1) throw new Error("RELEASE_COPY_FAILED");
          offset += bytesWritten;
        }
      }
      const after = await input.stat();
      if (after.dev !== before.dev || after.ino !== before.ino || after.size !== before.size ||
          after.mtimeMs !== before.mtimeMs || hash.digest("hex") !== expected.sha256)
        throw new Error("RELEASE_SOURCE_CHANGED");
      await output.chmod(expected.mode);
      await output.sync();
    } finally { await output.close(); }
  } finally { await input.close(); }
}

// The caller must have built the source in a separate non-root workspace.
// A failed copy remains in protected staging for the transaction's recovery review.
export async function publishPreparedRelease({ sourceRoot, sourceSha, expectedDigest, releaseParent,
  anchor = "/", ownerUid = 0 } = {}) {
  if (!isAbsolute(sourceRoot ?? "") || !/^[a-f0-9]{40}$/.test(sourceSha ?? "") ||
      !/^[a-f0-9]{64}$/.test(expectedDigest ?? "")) throw new Error("RELEASE_INPUT_INVALID");
  await protectedParent(releaseParent, anchor, ownerUid);
  const manifest = await createArtifactManifest(sourceRoot, sourceSha);
  if (manifest.digest !== expectedDigest ||
      (process.platform !== "win32" &&
        [...manifest.directories, ...manifest.files].some(entry => entry.mode & 0o022)))
    throw new Error("RELEASE_SOURCE_UNVERIFIED");
  const staging = join(releaseParent, `.staging-${randomUUID()}`);
  await mkdir(staging, { mode: 0o700 });
  await syncDirectory(releaseParent);
  for (const entry of manifest.directories) {
    const target = join(staging, ...entry.path.split("/"));
    await mkdir(target, { mode: 0o700 });
    await syncDirectory(join(target, ".."));
  }
  for (const entry of manifest.files) {
    await copyVerifiedFile(join(sourceRoot, ...entry.path.split("/")),
      join(staging, ...entry.path.split("/")), entry);
    await syncDirectory(join(staging, ...entry.path.split("/").slice(0, -1)));
  }
  for (const entry of [...manifest.directories].reverse()) {
    const target = join(staging, ...entry.path.split("/"));
    await chmod(target, entry.mode);
    await syncDirectory(target);
  }
  if (!(await verifyArtifact(staging, manifest, expectedDigest)).ok)
    throw new Error("RELEASE_PUBLICATION_MISMATCH");
  const published = join(releaseParent, `${sourceSha}-${expectedDigest}`);
  try { await lstat(published); throw new Error("RELEASE_EXISTS"); }
  catch (error) { if (error.code !== "ENOENT") throw error; }
  await rename(staging, published);
  await syncDirectory(releaseParent);
  return { path: published, sourceSha, digest: expectedDigest, manifest };
}
