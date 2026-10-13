// A small Node wrapper around @atep/core for people who want to start with
// files and text. It adds nothing to the protocol: every envelope is the same
// bytes the core produces, and the file on disk IS the envelope.
//
//   const me = await ATEP.open("./my-agent");        // creates keys on first use
//   me.seal("hello", { to: "./peer/identity.pub", out: "hello.atep" });
//   const r = peer.read("hello.atep");                // { ok, text, signer } or { ok: false, step, error }
//
// Not part of @atep/core at this time; the intent is to fold it into the package
// in a later release, and the API may change when that happens. Experimental
// like the rest of the alpha.
import { readFileSync, writeFileSync, mkdirSync, existsSync } from "node:fs";
import { join, dirname, basename } from "node:path";
import { init, Identity, encrypt, verify, withAttestations, agentId, hexToBytes } from "@atep/core";

const te = new TextEncoder();
const td = new TextDecoder();
/** Write `bytes` to `path`, creating missing parent folders. */
function writeOut(path, bytes) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, bytes);
}
/**
 * A public bundle, from bytes or a file. A file named `atep-<agent id>.pub`
 * (what `exportPublic` writes) is checked against its own name: the Agent ID
 * is the hash of the bundle, so a swapped or damaged file is refused.
 */
function bundleBytes(x) {
  const bytes = asBytes(x);
  if (typeof x === "string") {
    const m = /^atep-([a-z2-7]{52})\.pub$/.exec(basename(x));
    if (m && agentId(bytes) !== `atep:${m[1]}`) {
      throw new Error(`${basename(x)}: the file does not match the Agent ID in its name`);
    }
  }
  return bytes;
}
const asBytes = (x) => (x instanceof Uint8Array ? x : new Uint8Array(readFileSync(x)));

export class ATEP {
  #identity;
  #roots;
  #claim;
  #seen = new Set();
  #now;

  /**
   * Load the identity in `dir`, or create it on first use.
   * `dir/identity.key` is the secret (mode 0600, never share it);
   * `dir/identity.pub` is the public bundle you give to others.
   * Options: `roots` (files or bytes of issuer bundles you trust), `claim`
   * (require this claim from one of those roots), `now` (Unix seconds, for tests).
   */
  static async open(dir, { roots = [], claim, now } = {}) {
    await init();
    mkdirSync(dir, { recursive: true });
    const keyPath = join(dir, "identity.key");
    let identity;
    if (existsSync(keyPath)) {
      identity = Identity.fromSecret(new Uint8Array(readFileSync(keyPath)));
    } else {
      identity = Identity.generate(true);
      writeFileSync(keyPath, identity.exportSecret(), { mode: 0o600 });
      writeFileSync(join(dir, "identity.pub"), identity.publicBundle);
    }
    return new ATEP(identity, roots.map((r) => ({ bytes: bundleBytes(r) })), claim, now);
  }

  /**
   * Use a secret key you already have, from a file path or as bytes (for
   * example from a secrets manager), instead of a folder. Nothing is written
   * to disk. Same options as `open`. The public bundle is `agent.bundle`;
   * save it yourself if others need it.
   */
  static async fromKey(secret, { roots = [], claim, now } = {}) {
    await init();
    const identity = Identity.fromSecret(asBytes(secret));
    return new ATEP(identity, roots.map((r) => ({ bytes: bundleBytes(r) })), claim, now);
  }

  constructor(identity, roots, claim, now) {
    this.#identity = identity;
    this.#roots = roots;
    this.#claim = claim;
    this.#now = now;
  }

  /** Your Agent ID (a hash of your public keys). */
  get id() { return this.#identity.agentId; }
  /** Your public bundle, the bytes to give to anyone who should send to you. */
  get bundle() { return this.#identity.publicBundle; }

  /**
   * Write your public bundle to `dir` as `atep-<agent id>.pub` and return the
   * path. The name carries the Agent ID, so whoever receives the file can
   * check it (the class does this when it loads such a file). The file is
   * public; the colon of the ID is left out because Windows forbids it in names.
   */
  exportPublic(dir = ".") {
    const path = join(dir, `atep-${this.id.slice("atep:".length)}.pub`);
    writeOut(path, this.bundle);
    return path;
  }

  /**
   * Sign `text`, encrypt it to `to` (a bundle file or bytes) and return the
   * envelope bytes. With `out`, also write them to that file.
   * `attestation` (file or bytes) is attached so the receiver can check claims.
   */
  seal(text, { to, out, attestation, contentType = "text/plain", ttl = 300 } = {}) {
    const t = this.#now ?? Math.floor(Date.now() / 1000);
    let signed = this.#identity.sign(te.encode(text), { contentType, issuedAt: t, expiresAt: t + ttl, nonce: crypto.getRandomValues(new Uint8Array(16)) });
    if (attestation) signed = withAttestations(signed, [asBytes(attestation)]);
    const bytes = encrypt(signed, bundleBytes(to));
    if (out) writeOut(out, bytes);
    return bytes;
  }

  /**
   * As an issuer: attest that agent `subject` holds `claim`. Returns the
   * attestation bytes; with `out`, also writes them to that file. An
   * attestation is a public trust document: signed, not encrypted, with the
   * issuer's bundle inside, so anyone can check it with `ATEP.check`.
   */
  attest(subject, claim, { ttl = 86400, data, out } = {}) {
    const t = this.#now ?? Math.floor(Date.now() / 1000);
    const bytes = this.#identity.issueAttestation({ subject, claim, issuedAt: t - 10, expiresAt: t + ttl, data, includeBundle: true });
    if (out) writeOut(out, bytes);
    return bytes;
  }

  /**
   * Verify an envelope (file or bytes) addressed to you. On success the text is
   * released: `{ ok: true, text, signer, claims }`. On failure `{ ok: false,
   * step, error }` and no payload. A nonce seen before is rejected (replay).
   */
  read(file) {
    const policy = { known_bundles: this.#roots.map((r) => r.bytes), seen_nonces: [...this.#seen] };
    if (this.#claim) policy.trust = { roots: this.#roots.map((r) => ATEP.idOf(r.bytes)), rules: [{ claim: this.#claim }] };
    const r = verify(asBytes(file), policy, { recipient: this.#identity, now: this.#now });
    if (!r.ok) return { ok: false, step: r.step, error: r.error };
    this.#seen.add(r.nonce_hex);
    return { ok: true, text: td.decode(hexToBytes(r.payload_hex)), signer: r.signer, claims: r.claims.map((c) => c.claim) };
  }

  /** Verify a public trust document (attestation, revocation list, checkpoint) that is not encrypted. */
  static async check(file, { now } = {}) {
    await init();
    const r = verify(asBytes(file), {}, { now });
    return r.ok ? { ok: true, signer: r.signer } : { ok: false, step: r.step, error: r.error };
  }

  /** Agent ID of a public bundle. */
  static idOf(bundle) { return agentId(bundle); }
}
