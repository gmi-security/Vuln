import test from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmod, link, mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { calculateControllerBundleDigest, readControllerBundle } from "../ops/controller-bundle.mjs";
import { installOperatorCommand, publishControllerBundle } from "../ops/installer.mjs";

const repository = fileURLToPath(new URL("../", import.meta.url));

test("installer entrypoint refuses a development checkout before publication", () => {
  const result = spawnSync(process.execPath,
    [join(repository, "ops/install-controller.mjs"), repository, "a".repeat(64)],
    { encoding: "utf8", timeout: 5000 });
  assert.equal(result.status, 1);
  assert.match(result.stderr, /^(ROOT_REQUIRED|INSTALLER_UNPROTECTED)\r?\n$/);
});

async function copyBundle(source, digest) {
  for (const { path, bytes } of await readControllerBundle(repository, digest)) {
    const target = join(source, path);
    await mkdir(dirname(target), { recursive: true, mode: 0o700 });
    await writeFile(target, bytes);
  }
}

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
    await copyBundle(source, digest);
    await writeFile(join(source, "ops/vuln.mjs"), "changed installer source\n");
    await assert.rejects(() => publishControllerBundle({ sourceRoot: source, destinationParent: parent,
      reviewedSha256: digest, anchor: root, ownerUid: null }), /BUNDLE_DIGEST_MISMATCH/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("Linux source links and writable install parent fail closed", { skip: process.platform !== "linux" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-installer-"));
  try {
    const source = join(root, "source");
    const parent = join(root, "versions");
    await mkdir(source, { mode: 0o700 });
    await mkdir(parent, { mode: 0o700 });
    const digest = await calculateControllerBundleDigest(repository);
    await copyBundle(source, digest);
    const file = join(source, "ops/vuln.mjs");
    await link(file, join(source, "ops/vuln-hardlink.mjs"));
    await assert.rejects(() => readControllerBundle(source, digest), /BUNDLE_SOURCE_UNSAFE/);
    await rm(join(source, "ops/vuln-hardlink.mjs"));
    await rm(file);
    await symlink(join(repository, "ops/vuln.mjs"), file);
    await assert.rejects(() => readControllerBundle(source, digest), /BUNDLE_SOURCE_UNSAFE/);
    await chmod(parent, 0o777);
    await assert.rejects(() => publishControllerBundle({ sourceRoot: repository, destinationParent: parent,
      reviewedSha256: digest, anchor: root, ownerUid: null }), /INSTALL_PARENT_UNPROTECTED/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("Linux installs a root-scope command from the sealed version and rejects a replaced command",
  { skip: process.platform !== "linux" }, async () => {
    const root = await mkdtemp(join(tmpdir(), "vuln-installer-"));
    try {
      const versions = join(root, "versions");
      const bin = join(root, "bin");
      await mkdir(versions, { mode: 0o700 });
      await mkdir(bin, { mode: 0o700 });
      const digest = await calculateControllerBundleDigest(repository);
      const published = await publishControllerBundle({ sourceRoot: repository, destinationParent: versions,
        reviewedSha256: digest, anchor: root, ownerUid: null });
      const commandPath = join(bin, "vuln");
      const options = { versionPath: published.path, commandPath, nodeExecutable: process.execPath,
        reviewedSha256: digest, anchor: root, ownerUid: null };
      assert.equal((await installOperatorCommand(options)).code, "CONTROLLER_COMMAND_INSTALLED");
      const result = spawnSync(process.execPath, [commandPath, "status"], { encoding: "utf8", timeout: 5000 });
      assert.equal(result.status, 1);
      assert.match(result.stdout, /VULN/);
      await rm(commandPath);
      await symlink(join(repository, "ops/vuln.mjs"), commandPath);
      await assert.rejects(() => installOperatorCommand(options), /INSTALL_COMMAND_UNPROTECTED/);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
