import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { statSync, readFileSync, writeFileSync } from "node:fs";
import { ATEP } from "./atep.mjs";

const VECTOR = new URL("../../vectors/verify-positive/signed-trust-doc-inline-bundle.cbor", import.meta.url).pathname;

async function twoAgents() {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  const a = await ATEP.open(join(dir, "a"));
  const b = await ATEP.open(join(dir, "b"));
  return { dir, a, b, bPub: join(dir, "b", "identity.pub") };
}

test("the vector from the Dev page verifies", async () => {
  const r = await ATEP.check(VECTOR, { now: 1800000000 });
  assert.equal(r.ok, true);
  assert.match(r.signer, /^atep:/);
});

test("seal to a file and read it back", async () => {
  const { dir, a, b, bPub } = await twoAgents();
  try {
    const out = join(dir, "hello.atep");
    a.seal("hello", { to: bPub, out });
    const r = b.read(out);
    assert.equal(r.ok, true);
    assert.equal(r.text, "hello");
    assert.equal(r.signer, a.id);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the same envelope twice is a replay; a tampered one is refused", async () => {
  const { dir, a, b, bPub } = await twoAgents();
  try {
    const bytes = a.seal("once", { to: bPub });
    assert.equal(b.read(bytes).ok, true);
    const again = b.read(bytes);
    assert.equal(again.ok, false);
    assert.equal(again.error, "nonce_replayed");
    const bad = a.seal("x", { to: bPub });
    bad[bad.length - 1] ^= 1;
    assert.equal(b.read(bad).ok, false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("an envelope for someone else cannot be read", async () => {
  const { dir, a, b, bPub } = await twoAgents();
  try {
    const c = await ATEP.open(join(dir, "c"));
    assert.equal(c.read(a.seal("not for c", { to: bPub })).ok, false);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("keys are created once, the secret file is private, and reopening gives the same id", async () => {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const a1 = await ATEP.open(join(dir, "a"));
    const a2 = await ATEP.open(join(dir, "a"));
    assert.equal(a1.id, a2.id);
    assert.equal(statSync(join(dir, "a", "identity.key")).mode & 0o077, 0);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("with a required claim, only an attested sender is accepted", async () => {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const root = await ATEP.open(join(dir, "root"));
    const a = await ATEP.open(join(dir, "a"));
    const b = await ATEP.open(join(dir, "b"), { roots: [join(dir, "root", "identity.pub")], claim: "operator-of" });
    const bPub = join(dir, "b", "identity.pub");
    const attestation = root.attest(a.id, "operator-of");
    assert.equal(b.read(a.seal("no proof", { to: bPub })).ok, false);
    const r = b.read(a.seal("with proof", { to: bPub, attestation }));
    assert.equal(r.ok, true);
    assert.deepEqual(r.claims, ["https://atep.dev/claims/operator-of"]);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("seal and attest create missing folders for out, and an attestation file verifies publicly", async () => {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const a = await ATEP.open(join(dir, "a"));
    const b = await ATEP.open(join(dir, "b"));
    const sealed = join(dir, "outbox", "deep", "hello.atep");
    a.seal("hi", { to: join(dir, "b", "identity.pub"), out: sealed });
    assert.equal(b.read(sealed).text, "hi");
    const att = join(dir, "public", "operator.atep");
    a.attest(b.id, "operator-of", { out: att });
    const r = await ATEP.check(att);
    assert.equal(r.ok, true);
    assert.equal(r.signer, a.id);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("the Dev page demo script runs from an empty folder and refuses the replay", async () => {
  const { spawnSync } = await import("node:child_process");
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const demo = new URL("./demo.mjs", import.meta.url).pathname;
    const r = spawnSync(process.execPath, [demo], { cwd: dir, encoding: "utf8" });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.stdout, /text: 'hello bob'/);
    assert.match(r.stdout, /error: 'nonce_replayed'/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("fromKey uses an existing secret from a path or from bytes and writes nothing", async () => {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const a = await ATEP.open(join(dir, "a"));
    const b = await ATEP.open(join(dir, "b"));
    const keyPath = join(dir, "a", "identity.key");
    const fromPath = await ATEP.fromKey(keyPath);
    const fromBytes = await ATEP.fromKey(new Uint8Array(readFileSync(keyPath)));
    assert.equal(fromPath.id, a.id);
    assert.equal(fromBytes.id, a.id);
    const r = b.read(fromPath.seal("same agent", { to: b.bundle }));
    assert.equal(r.ok, true);
    assert.equal(r.signer, a.id);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("exportPublic names the file by Agent ID and a swapped or damaged file is refused", async () => {
  const dir = await mkdtemp(join(tmpdir(), "atep-qs-"));
  try {
    const a = await ATEP.open(join(dir, "a"));
    const b = await ATEP.open(join(dir, "b"));
    const file = b.exportPublic(join(dir, "contacts"));
    assert.equal(file.split("/").pop(), `atep-${b.id.slice(5)}.pub`);
    assert.equal(b.read(a.seal("named file", { to: file })).text, "named file");

    // damaged bytes under the same name
    const bad = new Uint8Array(readFileSync(file));
    bad[100] ^= 1;
    writeFileSync(file, bad);
    assert.throws(() => a.seal("x", { to: file }), /does not match the Agent ID in its name/);

    // someone else's bundle under this name
    writeFileSync(file, a.bundle);
    assert.throws(() => a.seal("x", { to: file }), /does not match/);

    // a file with any other name is not checked (identity.pub still works)
    assert.equal(b.read(a.seal("plain name", { to: join(dir, "b", "identity.pub") })).ok, true);
  } finally { await rm(dir, { recursive: true, force: true }); }
});
