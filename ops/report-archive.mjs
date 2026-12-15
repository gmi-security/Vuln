import { createHash } from "node:crypto";
import { inflateRawSync } from "node:zlib";

const reject = code => ({ ok: false, code });
const name = Buffer.from("validation-report.json");

// The evidence artifact contains exactly one bounded JSON file; nothing is extracted to disk.
export function verifyReportArchive(archive, expectedSha256) {
  if (!Buffer.isBuffer(archive) || archive.length < 52 || archive.length > 8_388_608 ||
      !/^[a-f0-9]{64}$/.test(expectedSha256 ?? "")) return reject("REPORT_ARCHIVE_INVALID");
  if (createHash("sha256").update(archive).digest("hex") !== expectedSha256)
    return reject("REPORT_ARCHIVE_DIGEST_MISMATCH");
  try {
    const end = archive.length - 22;
    if (archive.readUInt32LE(end) !== 0x06054b50 || archive.readUInt16LE(end + 4) !== 0 ||
        archive.readUInt16LE(end + 6) !== 0 || archive.readUInt16LE(end + 8) !== 1 ||
        archive.readUInt16LE(end + 10) !== 1 || archive.readUInt16LE(end + 20) !== 0)
      return reject("REPORT_ARCHIVE_INVALID");
    const centralSize = archive.readUInt32LE(end + 12);
    const central = archive.readUInt32LE(end + 16);
    if (central + centralSize !== end || centralSize < 46 + name.length ||
        archive.readUInt32LE(central) !== 0x02014b50) return reject("REPORT_ARCHIVE_INVALID");
    const flags = archive.readUInt16LE(central + 8);
    const method = archive.readUInt16LE(central + 10);
    const compressedSize = archive.readUInt32LE(central + 20);
    const plainSize = archive.readUInt32LE(central + 24);
    const nameLength = archive.readUInt16LE(central + 28);
    const extraLength = archive.readUInt16LE(central + 30);
    const commentLength = archive.readUInt16LE(central + 32);
    const local = archive.readUInt32LE(central + 42);
    if ((flags & ~0x8) !== 0 || ![0, 8].includes(method) || nameLength !== name.length ||
        extraLength !== 0 || commentLength !== 0 || centralSize !== 46 + nameLength ||
        compressedSize > 8_388_608 || plainSize < 1 || plainSize > 1_048_576 ||
        !archive.subarray(central + 46, central + 46 + nameLength).equals(name) ||
        local + 30 + nameLength > central || archive.readUInt32LE(local) !== 0x04034b50 ||
        archive.readUInt16LE(local + 6) !== flags || archive.readUInt16LE(local + 8) !== method ||
        archive.readUInt16LE(local + 26) !== nameLength || archive.readUInt16LE(local + 28) !== 0 ||
        !archive.subarray(local + 30, local + 30 + nameLength).equals(name))
      return reject("REPORT_ARCHIVE_INVALID");
    const start = local + 30 + nameLength;
    if (start + compressedSize > central) return reject("REPORT_ARCHIVE_INVALID");
    const compressed = archive.subarray(start, start + compressedSize);
    const plain = method === 0 ? compressed : inflateRawSync(compressed, { maxOutputLength: 1_048_576 });
    if (plain.length !== plainSize) return reject("REPORT_ARCHIVE_INVALID");
    const report = JSON.parse(plain.toString("utf8"));
    return report && typeof report === "object" && !Array.isArray(report) ?
      { ok: true, code: "REPORT_ARCHIVE_VERIFIED", report } : reject("REPORT_ARCHIVE_INVALID");
  } catch { return reject("REPORT_ARCHIVE_INVALID"); }
}
