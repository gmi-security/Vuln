const roles = ["unit", "database", "browser", "standalone", "support"];

export function checkTestInventory(inventory, tracked) {
  if (inventory?.version !== 1 || !Array.isArray(tracked) || roles.some(role => !Array.isArray(inventory[role])) ||
      Object.keys(inventory).sort().join() !== "browser,database,standalone,support,unit,version")
    return ["INVALID_INVENTORY"];
  const errors = [], seen = new Set(), files = new Set(tracked);
  for (const role of roles) for (const path of inventory[role]) {
    if (typeof path !== "string" || !path.startsWith("tests/") && !path.startsWith("scripts/audit/")) {
      errors.push(`INVALID_ENTRY:${path ?? "unknown"}`); continue;
    }
    if ((role === "unit" && !path.endsWith(".test.mjs")) ||
        (role === "database" && !/postgres|optional-database|platform-publication-load/.test(path)) ||
        (role === "browser" && !path.includes("browser")) ||
        (["standalone", "support"].includes(role) && path.endsWith(".test.mjs")))
      errors.push(`INVALID_ROLE:${path}`);
    if (seen.has(path)) errors.push(`DUPLICATE_ENTRY:${path}`);
    seen.add(path);
  }
  for (const path of tracked) if (!seen.has(path)) errors.push(`UNCLASSIFIED:${path}`);
  for (const path of seen) if (!files.has(path)) errors.push(`STALE_ENTRY:${path}`);
  return errors.sort();
}
