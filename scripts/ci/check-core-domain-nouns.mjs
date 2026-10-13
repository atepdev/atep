// The layering rule (spec/profiles/README.md): the core answers who sent an envelope, whether it was altered, what
// attestations the sender holds and whether they are revoked; what a payload means is a profile's business. This counts
// the domain nouns in the core text of the newest draft, and fails if the count rises above the recorded ceiling (zero
// since the split of Draft 10, so any such noun in the core text fails). Sections that may name a domain are left out:
// the abstract and status (1), the goals (3), the identity examples (4), the section about profiles (17), related work
// (18), the FAQ (19) and the revision history (Appendix A). Everything else, in particular the attestation, revocation,
// log, verification and conformance text, has to stay free of them: that belongs in a profile. Run from the repository root: node scripts/ci/check-core-domain-nouns.mjs [--update]
import fs from "node:fs";
import path from "node:path";

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), "..", "..");
const specDir = path.join(root, "spec");
const ceilingFile = path.join(root, "scripts", "ci", "core-domain-nouns.json");
const NOUNS = ["motion", "actuation", "safety", "fleet", "e-stop", "estop", "geofence", "robot", "robots", "robotic", "robotics"];

const drafts = fs.readdirSync(specDir).filter((f) => /^ATEP-Specification-Draft-\d+\.md$/.test(f)).sort();
const newest = drafts[drafts.length - 1];
const text = fs.readFileSync(path.join(specDir, newest), "utf8");

// Leave out the sections that may name a domain (see above).
const lines = text.split("\n");
const keep = [];
let skipping = false;
for (const l of lines) {
  if (/^## (1\.|3\.|4\.|17\.|18\.|19\.|Appendix A\.)/.test(l)) skipping = true;
  else if (/^## /.test(l)) skipping = false;
  if (!skipping) keep.push(l);
}
const body = keep.join("\n").toLowerCase();
const counts = {};
let total = 0;
for (const n of NOUNS) { const k = (body.match(new RegExp(`\\b${n}\\b`, "g")) || []).length; counts[n] = k; total += k; }

const ceilings = fs.existsSync(ceilingFile) ? JSON.parse(fs.readFileSync(ceilingFile, "utf8")) : {};
if (process.argv.includes("--update")) {
  if (ceilings[newest] != null && total > ceilings[newest]) { console.error(`refusing to raise the ceiling of ${newest} from ${ceilings[newest]} to ${total}`); process.exit(1); }
  ceilings[newest] = total;
  fs.writeFileSync(ceilingFile, JSON.stringify(ceilings, null, 2) + "\n");
  console.log(`${newest}: ceiling set to ${total}`);
  process.exit(0);
}
if (ceilings[newest] == null) { console.error(`${newest}: no ceiling recorded; run with --update once and commit scripts/ci/core-domain-nouns.json`); process.exit(1); }
if (total > ceilings[newest]) {
  console.error(`${newest}: ${total} domain nouns in the core text, ceiling ${ceilings[newest]}. A paragraph about motion, safety, evidence, custody or robots belongs in a profile (spec/profiles/README.md).`);
  console.error(JSON.stringify(counts));
  process.exit(1);
}
console.log(`${newest}: ${total} domain nouns in the core text (ceiling ${ceilings[newest]}); the aim is zero outside the profile pointer`);
