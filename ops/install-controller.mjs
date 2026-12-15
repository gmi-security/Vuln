#!/usr/bin/env node
import { lstat } from "node:fs/promises";
import { dirname, isAbsolute, join, parse, relative, sep } from "node:path";
import { fileURLToPath } from "node:url";

const bootstrap = dirname(fileURLToPath(import.meta.url));
const files = ["install-controller.mjs", "installer.mjs", "controller-bundle.mjs", "inspection.mjs"];

async function requireProtected(path, file = false) {
  if (!isAbsolute(path)) throw new Error("INSTALLER_UNPROTECTED");
  let current = parse(path).root;
  const root = await lstat(current);
  if (root.uid !== 0 || (root.mode & 0o022) || !root.isDirectory())
    throw new Error("INSTALLER_UNPROTECTED");
  for (const part of relative(current, path).split(sep).filter(Boolean)) {
    current = join(current, part);
    const info = await lstat(current);
    if (info.uid !== 0 || (info.mode & 0o022) || info.isSymbolicLink())
      throw new Error("INSTALLER_UNPROTECTED");
    const expectedFile = current === path && file;
    if (expectedFile ? !info.isFile() || info.nlink !== 1 || info.size > 1_048_576 :
      !info.isDirectory()) throw new Error("INSTALLER_UNPROTECTED");
  }
}

async function main() {
  if (process.platform !== "linux" || process.getuid?.() !== 0) throw new Error("ROOT_REQUIRED");
  const [sourceRoot, reviewedSha256, ...extra] = process.argv.slice(2);
  if (extra.length || !isAbsolute(sourceRoot ?? "") || !/^[a-f0-9]{64}$/.test(reviewedSha256 ?? ""))
    throw new Error("INSTALL_INPUT_INVALID");
  await requireProtected(bootstrap);
  for (const name of files) await requireProtected(join(bootstrap, name), true);
  const [{ readProtectedJson }, { publishControllerBundle, installOperatorCommand }] = await Promise.all([
    import("./inspection.mjs"), import("./installer.mjs")]);
  const config = await readProtectedJson("/etc/vuln/installer.json");
  if (!config || Object.keys(config).sort().join() !==
      "commandPath,destinationParent,nodeExecutable,version" || config.version !== 1 ||
      ![config.commandPath, config.destinationParent, config.nodeExecutable].every(path =>
        typeof path === "string" && isAbsolute(path)))
    throw new Error("INSTALL_CONFIG_INVALID");
  const published = await publishControllerBundle({ sourceRoot, destinationParent: config.destinationParent,
    reviewedSha256 });
  await installOperatorCommand({ versionPath: published.path, commandPath: config.commandPath,
    nodeExecutable: config.nodeExecutable, reviewedSha256 });
  process.stdout.write(`CONTROLLER_INSTALLED ${reviewedSha256}\n`);
}

try { await main(); }
catch (error) {
  const allowed = new Set(["ROOT_REQUIRED", "INSTALL_INPUT_INVALID", "INSTALLER_UNPROTECTED",
    "UNPROTECTED_FILE", "INSTALL_CONFIG_INVALID", "INSTALL_PARENT_UNPROTECTED",
    "BUNDLE_SOURCE_UNSAFE", "BUNDLE_DIGEST_MISMATCH", "INSTALL_VERSION_EXISTS",
    "INSTALL_WRITE_UNVERIFIED", "NODE_EXECUTABLE_UNTRUSTED", "INSTALL_COMMAND_UNPROTECTED"]);
  process.stderr.write(`${allowed.has(error.message) ? error.message : "INSTALL_FAILED"}\n`);
  process.exitCode = 1;
}
