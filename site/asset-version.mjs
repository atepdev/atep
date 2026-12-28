// Adds ?v=<hash of the file> to the links to the site's scripts and style sheet, so a browser or CDN that holds an
// old copy fetches the new one as soon as a page that names it is deployed. Pages themselves are cached for minutes.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), "atep.dev");
const cache = new Map();

export function version(name) {
  if (!cache.has(name)) {
    const text = fs.readFileSync(path.join(root, name), "utf8").replace(/\r\n/g, "\n");
    cache.set(name, crypto.createHash("sha256").update(text).digest("hex").slice(0, 10));
  }
  return cache.get(name);
}

export function stamp(html) {
  return html.replace(/((?:src|href)="\/?)(style\.css|site\.js|theme-boot\.js|highlight\.js)(?:\?v=[0-9a-f]+)?"/g,
    (_, lead, name) => `${lead}${name}?v=${version(name)}"`);
}
