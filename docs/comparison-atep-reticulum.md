# ATEP and Reticulum: a comparison

Status: a short working note written 2026-12-04. Reticulum facts come from its [README](https://github.com/markqvist/reticulum) and two pages of its manual ([what is Reticulum](https://reticulum.network/manual/whatis.html), [understanding Reticulum](https://reticulum.network/manual/understanding.html), manual version 1.6.2). The second manual page was only partly read as verbatim text (about two thirds); the rest came as a summary, and claims that rest on it are marked "summary". No Reticulum code was read or run, and nothing was tested together with ATEP. ATEP facts are from Draft 09 and this repository.

## In one paragraph

They sit at different layers and are not rivals. Reticulum is a networking stack: addressing, encrypted links, multi-hop routing and delivery over almost any medium, including very slow ones such as LoRa. ATEP is a trust layer: who sent a message, whether it was altered, which third-party attestations the sender holds and whether they are revoked. ATEP defines no transport and no routing. Reticulum, from what its manual says, has no attestations, revocation or transparency log. The two could be used together, with Reticulum as a rail that carries ATEP envelopes. That is an idea only; nothing has been built or tested.

## Side by side

| | ATEP | Reticulum |
| --- | --- | --- |
| Layer | Trust: identity, signed and sealed envelope, attestations, revocation, transparency log | Network: addressing, links, routing, delivery |
| Transport and routing | None defined; carries envelope bytes over any carrier | Self-configuring multi-hop routing, no central authority, works over LoRa, serial, packet radio, TCP, UDP, Ethernet |
| Signatures | Ed25519 plus ML-DSA-65, both must verify | Ed25519 |
| Key exchange | X25519 plus ML-KEM-768 | X25519 |
| Post-quantum | Yes, hybrid by design (not audited, not proof) | None listed in the README or the two manual pages |
| Symmetric cipher | AES-256-GCM | AES-256-CBC with HMAC-SHA256 (a Fernet-style token) |
| Forward secrecy | Not in the envelope; a later compromise of a recipient key reveals past envelopes (a sessions design is a Draft 10 candidate) | Stated for links and, with ratchets, for single packets |
| Sender anonymity | No: the signer is named | Initiator anonymity by default; no source addresses on packets |
| Address or identity | Agent ID is the full SHA-256 of the public-key bundle (32 bytes) | Destination hash is SHA-256 truncated to 16 bytes (128 bits) |
| Attestations, revocation, transparency | Yes (attestations, signed revocation lists, a log) | None in the manual; its future list names signed blackhole lists and inter-network trust, not implemented (summary) |
| Smallest message | About 4.7 KB signed, about 8 KB signed, sealed and with the sender's keys | 500-byte physical MTU; an encrypted link costs 3 packets of 297 bytes in total; works at 5 bits per second |
| Source of truth | A written specification and test vectors (591; Rust and an independent Python implementation pass them) | The Python reference implementation is the authority; no separate specification |
| Other implementations | Rust, npm (wraps the Rust code), Python | Python reference, microReticulum (C++), Reticulum-Go |
| Maturity as stated | `0.1.0-alpha.6`, published as experimental, not audited | README says the API and wire format are stable; audit status not checked |

## Where they overlap

Both use Ed25519 and X25519, both rest on keys instead of a registry, and both need no central authority. Both aim to work offline or on poor links, though they get there differently: ATEP verifies a message from cached keys and revocation lists, Reticulum routes it hop by hop.

## Where they differ

* **Question answered.** Reticulum answers "how does this reach that address, privately". ATEP answers "who is this, and what do third parties say about it".
* **Size.** ATEP's hybrid signatures make every envelope thousands of bytes. Reticulum is built for tiny packets. This is the main practical gap, and it is the same one found in the LoRa question (note 51 of the private to-do list).
* **Quantum.** ATEP is hybrid post-quantum; Reticulum's listed primitives are not. Neither manual page mentions a migration plan.
* **Anonymity versus accountability.** Reticulum hides the sender by default; ATEP names the signer on purpose, because attestations and revocation need a subject.
* **Specification.** ATEP is specified in text and checked by vectors. Reticulum is defined by its code.

## How they could work together (an idea, not designed)

* A Reticulum rail module for Rails (Radio, UHF, LoRa via its RNode hardware) would carry ATEP envelopes in pieces over its reliable-delivery features (the README names Channel and Buffer). It would answer the LoRa question without changing the ATEP envelope.
* The rail needs a built-in sender and receiver. Reticulum is Python, and Rails modules are forms only, so this is new node code, plus a LoRa board on the Pi.
* An ATEP Agent ID and a Reticulum destination hash are different things (32 bytes against 16). A mapping would be needed; its design is not started.
* An envelope sent over Reticulum would be double-sealed (ATEP's hybrid inside Reticulum's X25519 link). That is acceptable, and the ATEP seal is the one that is post-quantum.

## Not checked

The Reticulum code and its tests; its Interfaces and RNode pages; its Resource transfer mechanism; whether it has been audited; address-derivation details; real LoRa throughput through it; the other Reticulum projects (LXMF, Sideband, NomadNet) beyond their names. The README warns that many "implementations" found online are LLM-generated fakes, so any Reticulum software should come from the official repository.

## Candidate next steps (none decided)

No further reading of Reticulum is planned (owner decision, 2026-12-05). If a Reticulum rail is ever pursued, a small first test would carry one real ATEP envelope between two machines over Reticulum on a TCP link, then on LoRa hardware when we have it.
