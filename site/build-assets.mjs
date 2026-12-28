// Stamps the hand-written pages with the current versions of the scripts and style sheet (see asset-version.mjs).
// The claim pages get theirs from build-claims.mjs. Run this after changing style.css or a script.
//
//   node site/build-assets.mjs           write the pages
//   node site/build-assets.mjs --check   fail (exit 1) when a page is stale
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { stamp } from "./asset-version.mjs";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "atep.dev");
const check = process.argv.includes("--check");
const stale = [];
for (const f of fs.readdirSync(root).filter((f) => f.endsWith(".html")).sort()) {
  const file = path.join(root, f);
  const now = fs.readFileSync(file, "utf8");
  const next = stamp(now);
  if (next === now) continue;
  stale.push(f);
  if (!check) fs.writeFileSync(file, next);
}
if (check && stale.length) {
  console.error(`FAIL old asset versions in ${stale.join(", ")}\nrun: node site/build-assets.mjs`);
  process.exit(1);
}
console.log(check ? "asset versions up to date" : `stamped ${stale.length} pages`);
