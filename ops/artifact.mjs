import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readdir } from "node:fs/promises";
import { join } from "node:path";

const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");
const unsafe = () => { throw new Error("UNSAFE_ARTIFACT"); };

export async function createArtifactManifest(root, sourceSha) {
  if (!/^[a-f0-9]{40}$/.test(sourceSha ?? "")) unsafe();
  const rootInfo = await lstat(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) unsafe();
  const files = [], directories = [];
  async function walk(directory, prefix = "") {
    const names = (await readdir(directory)).sort();
    for (const name of names) {
      if (name.startsWith(".env") || name === ".git" || name === ".validation") unsafe();
      const path = join(directory, name), relativePath = prefix + name;
      const info = await lstat(path);
      if (info.isSymbolicLink() || files.length + directories.length >= 100_000) unsafe();
      if (info.isDirectory()) {
        directories.push({ path: relativePath, mode: info.mode & 0o777 });
        await walk(path, relativePath + "/");
      } else if (info.isFile() && info.nlink === 1) {
        const handle = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
        try {
          const before = await handle.stat();
          if (!before.isFile() || before.nlink !== 1 || before.dev !== info.dev || before.ino !== info.ino) unsafe();
          const hash = createHash("sha256");
          for await (const chunk of handle.createReadStream({ autoClose: false })) hash.update(chunk);
          const after = await handle.stat();
          if (after.dev !== before.dev || after.ino !== before.ino || after.size !== before.size ||
              after.mtimeMs !== before.mtimeMs) unsafe();
          files.push({ path: relativePath, size: before.size, mode: before.mode & 0o777, sha256: hash.digest("hex") });
        } finally { await handle.close(); }
      } else unsafe();
    }
  }
  await walk(root);
  if (!files.length) unsafe();
  const body = { version: 1, sourceSha, directories, files };
  return { ...body, digest: digest(body) };
}

export async function verifyArtifact(root, manifest, expectedDigest) {
  if (!/^[a-f0-9]{64}$/.test(expectedDigest ?? "") || manifest?.digest !== expectedDigest ||
      !/^[a-f0-9]{40}$/.test(manifest?.sourceSha ?? "") || manifest.version !== 1 ||
      !Array.isArray(manifest.directories) || !Array.isArray(manifest.files) ||
      Object.keys(manifest).sort().join() !== "digest,directories,files,sourceSha,version" ||
      digest({ version: manifest.version, sourceSha: manifest.sourceSha,
        directories: manifest.directories, files: manifest.files }) !== expectedDigest)
    return { ok: false, code: "ARTIFACT_DIGEST_MISMATCH" };
  try {
    const actual = await createArtifactManifest(root, manifest.sourceSha);
    return actual.digest === expectedDigest ? { ok: true, code: "ARTIFACT_MATCH" } :
      { ok: false, code: "ARTIFACT_CONTENT_CHANGED" };
  } catch { return { ok: false, code: "ARTIFACT_CONTENT_CHANGED" }; }
}
