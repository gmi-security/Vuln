import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { calculateControllerBundleDigest, readControllerBundle } from "../ops/controller-bundle.mjs";
import { publishControllerBundle } from "../ops/installer.mjs";

const repository = fileURLToPath(new URL("../", import.meta.url));

test("fixed reviewed bundle publishes once into a protected version directory", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-installer-"));
  try {
    const digest = await calculateControllerBundleDigest(repository);
    const files = await readControllerBundle(repository, digest);
    assert.ok(files.length > 10);
    const parent = join(root, "versions");
    await mkdir(parent, { mode: 0o700 });
    const published = await publishControllerBundle({ sourceRoot: repository, destinationParent: parent,
      reviewedSha256: digest, anchor: root, ownerUid: null });
    assert.equal(published.code, "CONTROLLER_BUNDLE_PUBLISHED");
    assert.equal(await calculateControllerBundleDigest(published.path), digest);
    assert.deepEqual(await readFile(join(published.path, "docs/assets/branding/vuln-terminal.txt")),
      await readFile(join(repository, "docs/assets/branding/vuln-terminal.txt")));
    await assert.rejects(() => publishControllerBundle({ sourceRoot: repository, destinationParent: parent,
      reviewedSha256: digest, anchor: root, ownerUid: null }), /INSTALL_VERSION_EXISTS/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("changed source fails external digest check before publishing", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-installer-"));
  try {
    const source = join(root, "source");
    const parent = join(root, "versions");
    await mkdir(source, { mode: 0o700 });
    await mkdir(parent, { mode: 0o700 });
    const digest = await calculateControllerBundleDigest(repository);
    for (const { path, bytes } of await readControllerBundle(repository, digest)) {
      const target = join(source, path);
      await mkdir(dirname(target), { recursive: true, mode: 0o700 });
      await writeFile(target, bytes);
    }
    await writeFile(join(source, "ops/vuln.mjs"), "changed installer source\n");
    await assert.rejects(() => publishControllerBundle({ sourceRoot: source, destinationParent: parent,
      reviewedSha256: digest, anchor: root, ownerUid: null }), /BUNDLE_DIGEST_MISMATCH/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
