import { readFile, stat } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

function withoutFences(text) {
  let fence = null;
  return text.split(/\r?\n/).map((line) => {
    const marker = line.match(/^\s{0,3}(`{3,}|~{3,})/);
    if (marker && !fence) { fence = marker[1]; return ""; }
    if (marker && fence && marker[1][0] === fence[0] && marker[1].length >= fence.length) {
      fence = null;
      return "";
    }
    return fence ? "" : line;
  }).join("\n");
}

function withoutHeadingTags(value) {
  let plain = "";
  for (let index = 0; index < value.length; index++) {
    if (value[index] !== "<") { plain += value[index]; continue; }
    const end = value.indexOf(">", index + 1);
    if (end >= 0) index = end;
  }
  return plain;
}

function headings(text) {
  const seen = new Map();
  const result = new Set();
  for (const line of withoutFences(text).split("\n")) {
    const match = line.match(/^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$/);
    if (!match) continue;
    const base = withoutHeadingTags(match[1]).toLowerCase().replace(/[^\p{L}\p{N}_\-\s]/gu, "").replace(/\s/g, "-");
    const count = seen.get(base) || 0;
    seen.set(base, count + 1);
    result.add(count ? `${base}-${count}` : base);
  }
  return result;
}

export async function checkDocuments(root, files) {
  const errors = [];
  for (const file of files) {
    const source = resolve(root, file);
    const text = withoutFences(await readFile(source, "utf8"));
    for (const match of text.matchAll(/\]\(([^\s)]+)(?:\s+"[^"]*")?\)/g)) {
      const url = match[1].replace(/^<|>$/g, "");
      if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(url)) continue;
      let path, anchor;
      try {
        const parts = url.split("#", 2);
        path = decodeURIComponent(parts[0].split("?")[0]);
        anchor = parts[1] === undefined ? null : decodeURIComponent(parts[1]);
      } catch {
        errors.push({ file, target: url, code: "INVALID_LINK" });
        continue;
      }
      const target = path ? resolve(dirname(source), path) : source;
      let info;
      try { info = await stat(target); }
      catch { errors.push({ file, target: url, code: "MISSING_TARGET" }); continue; }
      if (anchor && info.isFile() && !headings(await readFile(target, "utf8")).has(anchor)) {
        errors.push({ file, target: url, code: "MISSING_ANCHOR" });
      }
    }
  }
  return errors;
}

async function main() {
  const files = process.argv.slice(2);
  if (!files.length) {
    console.error("Provide one or more Markdown paths.");
    process.exitCode = 2;
    return;
  }
  const errors = await checkDocuments(process.cwd(), files);
  for (const error of errors) console.error(`${error.file}: ${error.code}: ${error.target}`);
  console.log(`Checked ${files.length} document(s): ${errors.length} broken link(s).`);
  if (errors.length) process.exitCode = 1;
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch(() => { console.error("Could not read a requested document."); process.exitCode = 1; });
}
