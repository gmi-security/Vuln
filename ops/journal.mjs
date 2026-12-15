import { createHash } from "node:crypto";
import { lstat, mkdir, open, readFile, readdir } from "node:fs/promises";
import { dirname, isAbsolute, join, relative, sep } from "node:path";

const transitions = Object.freeze({ PREPARED: ["EVIDENCE_VERIFIED", "STOPPED"],
  EVIDENCE_VERIFIED: ["BUILT", "STOPPED"], BUILT: ["DRAINING", "STOPPED"],
  DRAINING: ["DRAINED", "STOPPED"], DRAINED: ["ACTIVATING", "STOPPED"],
  ACTIVATING: ["VERIFYING", "STOPPED"], VERIFYING: ["ACTIVE", "STOPPED"], ACTIVE: [], STOPPED: [] });
const digest = body => createHash("sha256").update(JSON.stringify(body)).digest("hex");
const filename = sequence => `${String(sequence).padStart(6, "0")}.json`;
const validEvidence = evidence => evidence && typeof evidence === "object" &&
  Object.keys(evidence).sort().join() === "attempt,releaseArtifactSha256,runId,treeSha" &&
  /^[a-f0-9]{40}$/.test(evidence.treeSha ?? "") &&
  /^[a-f0-9]{64}$/.test(evidence.releaseArtifactSha256 ?? "") &&
  Number.isSafeInteger(evidence.runId) && evidence.runId > 0 &&
  Number.isSafeInteger(evidence.attempt) && evidence.attempt > 0;

async function protectedParent(path, anchor, ownerUid) {
  const relation = relative(anchor, dirname(path));
  if (!isAbsolute(path) || !isAbsolute(anchor) || relation.startsWith("..") || isAbsolute(relation))
    throw new Error("JOURNAL_PARENT_UNPROTECTED");
  let current = anchor;
  for (const part of ["", ...relation.split(sep).filter(Boolean)]) {
    if (part) current = join(current, part);
    const info = await lstat(current);
    if (!info.isDirectory() || info.isSymbolicLink() || (process.platform !== "win32" && (info.mode & 0o022)) ||
        (ownerUid !== null && info.uid !== ownerUid)) throw new Error("JOURNAL_PARENT_UNPROTECTED");
  }
}

async function durableWrite(path, record) {
  const handle = await open(path, "wx", 0o600);
  try { await handle.writeFile(JSON.stringify(record) + "\n"); await handle.sync(); }
  finally { await handle.close(); }
  if (process.platform === "linux") {
    const directory = await open(dirname(path), "r");
    try { await directory.sync(); } finally { await directory.close(); }
  }
}

async function readRecords(path) {
  const dir = await lstat(path);
  if (!dir.isDirectory() || dir.isSymbolicLink() || (process.platform !== "win32" && (dir.mode & 0o077)))
    throw new Error("JOURNAL_INVALID");
  const names = (await readdir(path)).sort();
  if (!names.length) throw new Error("JOURNAL_INVALID");
  let previous = null;
  let evidenceBinding = null;
  for (let sequence = 0; sequence < names.length; sequence++) {
    if (names[sequence] !== filename(sequence)) throw new Error("JOURNAL_INVALID");
    const recordPath = join(path, names[sequence]);
    const info = await lstat(recordPath);
    if (!info.isFile() || info.isSymbolicLink() || info.nlink !== 1 || info.size > 4096 ||
        (process.platform !== "win32" && (info.mode & 0o077))) throw new Error("JOURNAL_INVALID");
    const record = JSON.parse(await readFile(recordPath, "utf8"));
    const { checksum, ...body } = record;
    if (record.phase === "EVIDENCE_VERIFIED") {
      if (!validEvidence(record.evidence)) throw new Error("JOURNAL_INVALID");
      evidenceBinding = record.evidence;
    } else if (record.evidence !== undefined) throw new Error("JOURNAL_INVALID");
    if (record.version !== 1 || record.sequence !== sequence || !Object.hasOwn(transitions, record.phase) ||
        !/^[a-f0-9-]{36}$/.test(record.operationId ?? "") || !/^[a-f0-9]{40}$/.test(record.sourceSha ?? "") ||
        record.previous !== (previous?.checksum ?? null) || checksum !== digest(body) ||
        (previous && (record.operationId !== previous.operationId || record.sourceSha !== previous.sourceSha ||
          !transitions[previous.phase].includes(record.phase)))) throw new Error("JOURNAL_INVALID");
    previous = record;
  }
  return { ...previous, evidenceBinding };
}

export async function beginJournal(path, { operationId, sourceSha }, { anchor = "/", ownerUid = 0 } = {}) {
  if (!/^[a-f0-9-]{36}$/.test(operationId ?? "") || !/^[a-f0-9]{40}$/.test(sourceSha ?? ""))
    throw new Error("JOURNAL_INPUT_INVALID");
  await protectedParent(path, anchor, ownerUid);
  try { await mkdir(path, { mode: 0o700 }); }
  catch { throw new Error("JOURNAL_EXISTS"); }
  const body = { version: 1, sequence: 0, phase: "PREPARED", operationId, sourceSha, previous: null };
  await durableWrite(join(path, filename(0)), { ...body, checksum: digest(body) });
}

export async function appendJournal(path, operationId, phase, evidence) {
  let current;
  try { current = await readRecords(path); } catch { throw new Error("JOURNAL_INVALID"); }
  if (current.operationId !== operationId) throw new Error("JOURNAL_OWNER_MISMATCH");
  if (!transitions[current.phase].includes(phase)) throw new Error("JOURNAL_TRANSITION_INVALID");
  if (phase === "EVIDENCE_VERIFIED" ? !validEvidence(evidence) : evidence !== undefined)
    throw new Error("JOURNAL_INPUT_INVALID");
  const body = { version: 1, sequence: current.sequence + 1, phase, operationId,
    sourceSha: current.sourceSha, previous: current.checksum,
    ...(evidence === undefined ? {} : { evidence }) };
  await durableWrite(join(path, filename(body.sequence)), { ...body, checksum: digest(body) });
}

export async function inspectJournal(path) {
  try {
    const current = await readRecords(path);
    const ok = current.phase === "ACTIVE";
    return { ok, code: ok ? "TRANSACTION_COMPLETE" : "RECOVERY_REQUIRED",
      phase: current.phase, sequence: current.sequence,
      ...(current.evidenceBinding ? { evidence: current.evidenceBinding } : {}) };
  } catch { return { ok: false, code: "JOURNAL_INVALID" }; }
}
