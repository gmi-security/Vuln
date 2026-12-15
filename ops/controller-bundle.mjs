import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { isAbsolute, join } from "node:path";

export const controllerBundlePaths = Object.freeze([
  "ops/artifact.mjs", "ops/controller.mjs", "ops/github-evidence.mjs", "ops/inspection.mjs",
  "ops/journal.mjs", "ops/lock.mjs", "ops/pm2-inspection.mjs", "ops/report-archive.mjs",
  "ops/release-publication.mjs", "ops/resources.mjs", "ops/transaction.mjs", "ops/validation-contract.json",
  "ops/verify-ci-evidence.mjs", "ops/vuln.mjs",
  "scripts/testing/controller-readiness.mjs", "scripts/testing/evidence.mjs",
  "docs/assets/branding/vuln-terminal.txt", "docs/assets/branding/deployment-terminal.txt",
]);

async function loadBundle(root) {
  if (!isAbsolute(root)) throw new Error("BUNDLE_INPUT_INVALID");
  const rootInfo = await lstat(root);
  if (!rootInfo.isDirectory() || rootInfo.isSymbolicLink()) throw new Error("BUNDLE_SOURCE_UNSAFE");
  const hash = createHash("sha256").update("vuln-controller-bundle-v1\n");
  const files = [];
  let total = 0;
  for (const path of controllerBundlePaths) {
    let current = root;
    for (const part of path.split("/").slice(0, -1)) {
      current = join(current, part);
      const directory = await lstat(current);
      if (!directory.isDirectory() || directory.isSymbolicLink()) throw new Error("BUNDLE_SOURCE_UNSAFE");
    }
    const file = join(root, ...path.split("/"));
    const info = await lstat(file);
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1 || info.size < 1 ||
        info.size > 1_048_576 || total + info.size > 4_194_304) throw new Error("BUNDLE_SOURCE_UNSAFE");
    const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    let bytes;
    try {
      const before = await handle.stat();
      bytes = await handle.readFile();
      const after = await handle.stat();
      if (before.dev !== info.dev || before.ino !== info.ino || before.nlink !== 1 ||
          after.nlink !== 1 || after.dev !== before.dev ||
          after.ino !== before.ino || after.size !== before.size || after.mtimeMs !== before.mtimeMs ||
          bytes.length !== info.size) throw new Error("BUNDLE_SOURCE_UNSAFE");
    } finally { await handle.close(); }
    hash.update(`${path}\n${bytes.length}\n`).update(bytes);
    files.push({ path, bytes });
    total += bytes.length;
  }
  return { files, digest: hash.digest("hex") };
}

export async function calculateControllerBundleDigest(root) {
  return (await loadBundle(root)).digest;
}

export async function readControllerBundle(root, reviewedSha256) {
  if (!/^[a-f0-9]{64}$/.test(reviewedSha256 ?? "")) throw new Error("BUNDLE_INPUT_INVALID");
  const bundle = await loadBundle(root);
  if (bundle.digest !== reviewedSha256) throw new Error("BUNDLE_DIGEST_MISMATCH");
  return bundle.files;
}
