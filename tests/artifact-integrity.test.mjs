import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, link, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createArtifactManifest, verifyArtifact } from "../ops/artifact.mjs";

const sha = "a".repeat(40);

test("artifact manifest binds source, exact file inventory and bytes", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-artifact-"));
  try {
    await mkdir(join(root, "app"));
    await writeFile(join(root, "app", "server.js"), "console.log('ready')\n");
    const manifest = await createArtifactManifest(root, sha);
    assert.equal(manifest.version, 1);
    assert.equal(manifest.sourceSha, sha);
    assert.equal(manifest.files.length, 1);
    assert.deepEqual(await verifyArtifact(root, manifest, manifest.digest), { ok: true, code: "ARTIFACT_MATCH" });
    assert.equal((await verifyArtifact(root, manifest, "b".repeat(64))).code, "ARTIFACT_DIGEST_MISMATCH");
    assert.equal((await verifyArtifact(root, { ...manifest, files: [] }, manifest.digest)).code, "ARTIFACT_DIGEST_MISMATCH");
    await writeFile(join(root, "app", "server.js"), "console.log('changed')\n");
    assert.equal((await verifyArtifact(root, manifest, manifest.digest)).code, "ARTIFACT_CONTENT_CHANGED");
    await writeFile(join(root, "app", "server.js"), "console.log('ready')\n");
    await writeFile(join(root, "extra"), "unexpected");
    assert.equal((await verifyArtifact(root, manifest, manifest.digest)).code, "ARTIFACT_CONTENT_CHANGED");
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("artifact inventory refuses hardlinks", { skip: process.platform === "win32" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-artifact-"));
  try {
    await writeFile(join(root, "app.js"), "safe");
    await link(join(root, "app.js"), join(root, "second.js"));
    await assert.rejects(() => createArtifactManifest(root, sha), /UNSAFE_ARTIFACT/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("artifact inventory refuses environment files", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-artifact-"));
  try {
    await writeFile(join(root, ".env.production"), "secret");
    await assert.rejects(() => createArtifactManifest(root, sha), /UNSAFE_ARTIFACT/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("artifact inventory refuses symlinks", { skip: process.platform === "win32" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-artifact-"));
  try {
    await writeFile(join(root, "app.js"), "safe");
    await symlink(join(root, "app.js"), join(root, "link.js"));
    await assert.rejects(() => createArtifactManifest(root, sha), /UNSAFE_ARTIFACT/);
  } finally { await rm(root, { recursive: true, force: true }); }
});
