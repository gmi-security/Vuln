import test from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, mkdir, writeFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkDocuments } from "../scripts/check-documentation.mjs";

test("checks local files and heading anchors while ignoring fenced examples and external links", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-docs-"));
  try {
    await mkdir(join(root, "docs"));
    await writeFile(join(root, "README.md"), [
      "[Good](docs/guide.md#hello-world)",
      "[Missing file](docs/missing.md)",
      "[Missing heading](docs/guide.md#missing)",
      "[External](https://example.com)",
      "```md",
      "[Example](fake.md)",
      "```",
    ].join("\n"));
    await writeFile(join(root, "docs", "guide.md"), "# Hello world\n");
    const failures = await checkDocuments(root, ["README.md"]);
    assert.deepEqual(failures.map((item) => item.code), ["MISSING_TARGET", "MISSING_ANCHOR"]);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("ignores fragment-only links inside fenced blocks and recognizes duplicate heading suffixes", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-docs-"));
  try {
    await writeFile(join(root, "README.md"), "# Status\n## Status\n[Second](#status-1)\n");
    assert.deepEqual(await checkDocuments(root, ["README.md"]), []);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("heading slugs discard complete tags and an unmatched angle bracket", async () => {
  const root = await mkdtemp(join(tmpdir(), "vuln-docs-"));
  try {
    await writeFile(join(root, "README.md"), "# Hello <em>world</em>\n[Complete](#hello-world)\n# Topic <script\n[Incomplete](#topic-script)\n");
    assert.deepEqual(await checkDocuments(root, ["README.md"]), []);
  } finally { await rm(root, { recursive: true, force: true }); }
});
