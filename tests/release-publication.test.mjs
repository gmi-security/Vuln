import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createArtifactManifest, verifyArtifact } from "../ops/artifact.mjs";
import { publishPreparedRelease } from "../ops/release-publication.mjs";
import { runDeploymentTransaction } from "../ops/transaction.mjs";
import { inspectJournal } from "../ops/journal.mjs";

const sourceSha = "a".repeat(40);

test("prepared build publishes exact bytes into a versioned release and refuses overwrite",
  { skip: process.platform !== "linux" }, async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-release-"));
  try {
    const sourceRoot = join(root, "build"), releaseParent = join(root, "releases");
    await mkdir(sourceRoot, { mode: 0o700 });
    await mkdir(releaseParent, { mode: 0o700 });
    await mkdir(join(sourceRoot, "app"), { mode: 0o700 });
    await writeFile(join(sourceRoot, "app/server.mjs"), "export const ready = true;\n");
    const manifest = await createArtifactManifest(sourceRoot, sourceSha);
    const options = { sourceRoot, sourceSha, expectedDigest: manifest.digest, releaseParent,
      anchor: root, ownerUid: null };
    const release = await publishPreparedRelease(options);
    assert.equal(release.path, join(releaseParent, `${sourceSha}-${manifest.digest}`));
    assert.deepEqual(await verifyArtifact(release.path, manifest, manifest.digest),
      { ok: true, code: "ARTIFACT_MATCH" });
    assert.equal(await readFile(join(release.path, "app/server.mjs"), "utf8"), "export const ready = true;\n");
    await assert.rejects(() => publishPreparedRelease(options), /RELEASE_EXISTS/);
    await assert.rejects(() => publishPreparedRelease({ ...options, expectedDigest: "b".repeat(64) }),
      /RELEASE_SOURCE_UNVERIFIED/);
  } finally { await rm(root, { recursive: true, force: true }); }
  });

test("environment files cannot enter a published release", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-release-"));
  try {
    const sourceRoot = join(root, "build"), releaseParent = join(root, "releases");
    await mkdir(sourceRoot, { mode: 0o700 });
    await mkdir(releaseParent, { mode: 0o700 });
    await writeFile(join(sourceRoot, "server.mjs"), "export {};\n");
    const manifest = await createArtifactManifest(sourceRoot, sourceSha);
    await writeFile(join(sourceRoot, ".env"), "synthetic-only=1\n");
    await assert.rejects(() => publishPreparedRelease({ sourceRoot, sourceSha,
      expectedDigest: manifest.digest, releaseParent, anchor: root, ownerUid: null }),
    /UNSAFE_ARTIFACT/);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test("Linux transaction uses the published release digest through activation",
  { skip: process.platform !== "linux" }, async () => {
    const root = await mkdtemp(join(tmpdir(), "vuln-release-"));
    try {
      const sourceRoot = join(root, "build"), releaseParent = join(root, "releases"),
        journalRoot = join(root, "journals");
      for (const path of [sourceRoot, releaseParent, journalRoot]) await mkdir(path, { mode: 0o700 });
      await writeFile(join(sourceRoot, "server.mjs"), "export const ready = true;\n");
      const manifest = await createArtifactManifest(sourceRoot, sourceSha);
      let releasePath;
      const adapters = {
        verifyEvidence: async () => ({ trusted: true, sourceSha, treeSha: "b".repeat(40),
          runId: 42, attempt: 2, releaseArtifactSha256: manifest.digest }),
        inspectCurrent: async () => ({ generation: "old-generation" }),
        checkResources: async () => ({ ok: true }),
        build: async () => publishPreparedRelease({ sourceRoot, sourceSha,
          expectedDigest: manifest.digest, releaseParent, anchor: root, ownerUid: null }),
        verifyArtifact: async ({ release }) => {
          const result = await verifyArtifact(release.path, manifest, manifest.digest);
          return { ok: result.ok, sourceSha, digest: manifest.digest };
        },
        reconcileSchedulers: async () => ({ exclusive: true }),
        freezeAdmission: async () => ({ frozen: true }),
        drain: async () => ({ writersExited: true, checkpointsDurable: true }),
        activate: async ({ release }) => { releasePath = release.path; },
        verifyActive: async ({ operationId, release }) => ({ readReady: true, writeReady: true,
          writerExclusive: true, releaseMatch: release.path === releasePath,
          schedulerExclusive: true, operationId, sourceSha, releaseArtifactSha256: manifest.digest }),
      };
      const result = await runDeploymentTransaction({ lockPath: join(root, "lock"), journalRoot,
        sourceSha, anchor: root, ownerUid: null, adapters });
      assert.equal(result.code, "DEPLOYMENT_VERIFIED");
      assert.equal((await inspectJournal(result.journalPath)).evidence.releaseArtifactSha256, manifest.digest);
      assert.equal((await verifyArtifact(releasePath, manifest, manifest.digest)).ok, true);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
