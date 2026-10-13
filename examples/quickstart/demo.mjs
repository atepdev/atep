// The Dev page demo: two agents, one sealed message, one replay refused.
// Run it in an empty folder next to atep.mjs: node demo.mjs
import { ATEP } from "./atep.mjs";

// Open two agents. Each gets a folder holding its keys, created on first use:
//   identity.key is the secret (never share it), identity.pub is the public bundle.
// Every key is a hybrid pair: Ed25519 with ML-DSA-65 to sign, X25519 with ML-KEM-768 to encrypt.
const alice = await ATEP.open("./alice");
const bob = await ATEP.open("./bob");

// Alice signs "hello bob", encrypts it so only Bob can read it (using Bob's public
// bundle), and writes the sealed envelope to hello.atep in the current folder.
alice.seal("hello bob", { to: "./bob/identity.pub", out: "hello.atep" });

// Bob reads the file. This decrypts it and verifies Alice's signature, the time and
// that it has not been seen before; only then is the text released.
console.log(bob.read("hello.atep"));  // { ok: true, text: 'hello bob', signer: 'atep:...', claims: [] }

// Reading the same envelope again is refused: an envelope cannot be replayed.
console.log(bob.read("hello.atep"));  // { ok: false, step: 6, error: 'nonce_replayed' }
