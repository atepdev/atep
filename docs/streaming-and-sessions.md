# Streaming and sessions on ATEP: a design note

**Status of this note.** This is a design discussion, not part of the specification and not a profile. Nothing here is implemented, specified, vectored or tested, and no header label, payload type or media type named below is allocated. It was written by the ATEP project and has not been reviewed by anyone who builds streaming or real-time systems. It is published so that people who know these systems can tell us what is wrong. ATEP is not independently audited, and "quantum-safe" here means the hybrid use of the finalized NIST post-quantum standards, not "quantum-proof". It is a candidate for a later draft (see [`draft-10-plan.md`](draft-10-plan.md), row 6) and Draft 09 is published and is not changed by it.

The question: a robot or a spacecraft sends telemetry fifty times a second, or a station pushes video. A signed ATEP message costs about 3.4 KB of hybrid signatures (spec section 5, "Size"; about 4.7 KB for a minimal message with a 1 KB payload), which is fine for a command and wasteful for a 100 byte sensor tick. What can ATEP offer for streams without giving up what a message guarantees?

## 1. What stays true: a message is atomic

A message is verified whole or not at all, and that does not change.

* **The signature covers the whole payload.** ATEP signs, then encrypts. There is no safe incremental verification: a receiver cannot know the first half is authentic until it has the last byte, and acting on a prefix would let an attacker truncate a message.
* **Fail-closed is per message.** ATEP-R (spec section 17) says a receiver acts on a motion or actuation command only after verification passes. Acting on a partial payload is the failure the profile exists to prevent.
* **Offline verification stays cheap.** The budget assumes one signature check over one bounded message.

A stream is therefore built from messages, the way TLS, Signal and signed video build streams from discrete records. Nothing in Draft 09 blocks this, and a Draft 09 verifier ignores unknown header labels (spec section 5), so the additions below would not change how an existing verifier treats an existing message.

## 2. What the specification already says about sessions

Spec section 17 (ATEP-R) already has a paragraph on sessions: two agents establish a session key once with the hybrid KEM (X25519 and ML-KEM-768), then protect each message with AES-256-GCM under that key, re-keying every 15 minutes or 2^20 messages, whichever comes first. Group keys for fleet broadcast are distributed inside individually sealed envelopes.

Everything below is meant to extend that paragraph, not to compete with it. In particular this note takes AES-256-GCM and the 15 minute and 2^20 message limits from section 17 as the defaults. An earlier sketch of this idea offered a second cipher, a one hour default and a 2^32 chunk limit; those are dropped here unless the project decides, deliberately, to change section 17.

## 3. Three patterns

Pick by how much each chunk is worth proving on its own.

| | 1. Message per chunk | 2. Session key handoff | 3. Periodic summary |
| --- | --- | --- | --- |
| What is signed | Every chunk, full hybrid signature | One session-establishing message; chunks use AES-256-GCM under the session key | As pattern 2, plus a signed Merkle root every N chunks or seconds |
| Per-chunk cost | about 3.4 KB of signatures and one post-quantum verify | a nonce counter and a 16 byte tag | As pattern 2, plus one message per summary |
| Identity and attestations checked | Every chunk | Once, at session start | Once, at session start |
| Proof to a third party of who sent a chunk | Yes | No (both sides hold the key) | Yes, after the next summary lands |
| Good for | Command sequences, low rate decisions, anything a third party must verify chunk by chunk | Telemetry, video, high rate links | Telemetry that must be auditable later |
| Weak at | Rates above a few hundred chunks per second; tiny chunks | Proving who sent a given chunk | Latency before a chunk is provable (one summary interval) |

**Pattern 1.** Each message carries a stream identifier, a counter and the hash of the previous message. The receiver verifies each as it arrives and keeps the last hash. A gap or reorder shows in the counter, and a substituted chunk breaks the hash chain. Full ATEP guarantees on every chunk.

**Pattern 2.** One full message hands over a fresh 256 bit key (delivered by the message's own hybrid KEM, so the key has post-quantum confidentiality), a session identifier and an expiry. The stream then runs under AES-256-GCM with a nonce derived from a counter. The receiver's ATEP work happens once.

**Pattern 3.** Pattern 2 for the live stream, plus a signed summary every N chunks or T seconds carrying the session identifier, the range of chunks covered and a Merkle root over the hashes of their ciphertexts. Anyone holding the summary and the chunks can later show which chunks were sent, in which order, with the sender's signature over the root.

## 4. What it would add to the specification

All of it optional and additive, none of it yet allocated:

* Optional protected header fields for chunk binding (a stream identifier, a counter, and the previous message's hash). They sit in the protected header so the signature covers them. Labels have to be allocated from the private-use range after the existing `-70001` to `-70014`.
* Two payload types: one that establishes a session, one that summarizes a run of chunks.
* One sentence of normative text that a message is atomic: a receiver MUST NOT act on any part of a payload before the whole message passes verification.
* One ATEP-R rule: commands of class motion, actuation and safety are carried as individual messages and never as session-keyed chunks, and a session whose scope names those classes is rejected.

That last rule keeps fail-closed exact: every command that can move something is verified standalone, with its own signature and its own revocation check.

## 5. Open questions

1. **Section 17 against this note.** Extend the existing sessions paragraph, or replace it? This note assumes extend.
2. **Where the sender's attestations travel.** Spec section 5 already carries attestations in the unprotected header (label `-70009`). A session-establishing payload should not carry a second copy; the receiver should evaluate policy from the message header.
3. **Nonces in two directions.** A counter nonce under one shared key is unsafe if both sides send. Each direction needs its own key, or a direction bit in the nonce. This must be decided before anything is specified.
4. **Who may open a session.** The initiator only, or either side. A station pushing video to a craft is as valid as the reverse.
5. **Is the previous-message hash required when a counter is present?** Leaning yes: it costs 32 bytes.
6. **Summary defaults.** Interval, and whether summaries are submitted to a transparency log. The design commitments (spec section 16) say agent to agent messages are never submitted to a log, so a summary would at most be logged as a deployment choice by an issuer-facing party, and this needs care.
7. **Replay of a session-establishing message.** Handled by the existing nonce and `expires-at` rules plus a fresh session identifier, but only if the receiver tracks identifiers it has seen.

## 6. Security considerations a specification would have to state

* **Replay.** A valid captured message is still valid. Within a session the counter and the AEAD nonce prevent replaying chunks; an old session-establishing message is stopped by its expiry and nonce.
* **Nonce reuse is fatal** under AES-GCM: it leaks plaintext relationships and breaks authentication. The safest rule is a new session after every sender restart, not a persisted counter.
* **Key lifetime.** The session key lives in memory only and is discarded at expiry, at the message limit, on any verification failure and on revocation of the sender's relevant attestation.
* **Revocation during a session.** Pattern 2 checks attestations once. If the sender's attestation is revoked mid-session, the receiver learns it at its next revocation list refresh, not at the next chunk. Receivers with a fail-closed posture should re-evaluate policy on each refresh and tear down sessions that no longer pass. This is the one place streaming weakens ATEP's per-message guarantee, and a specification should say so plainly.
* **Non-repudiation.** Pattern 2 alone cannot show a third party which side produced a chunk. Pattern 3 restores that at the granularity of one summary interval; chunk level proof needs pattern 1.
* **Relays.** A relay forwards envelope bytes unchanged and cannot read session chunks, but it can drop or delay them. ATEP does nothing about that (see [`space-links.md`](space-links.md), section 2).
* **Post-quantum posture.** The session key is protected by the hybrid KEM when delivered, and AES-256 is not known to be weakened below a comfortable margin by quantum computers. That is a statement about the choice of primitives, not a proof, and it has not been reviewed.

## 7. What would make this real

* A decision on the open questions above, in particular 1 and 3.
* Measured sizes from the Rust core for the new messages, so the overhead figures are exact.
* CDDL for the header fields and payload types, and vectors in the existing style: a short pattern 1 stream with a swapped message that must fail, a session with a reused nonce that must fail, and a summary with a valid inclusion proof for one chunk and an invalid one for a tampered chunk. New vectors are appended last and are generated from fixed seeds.
* An implementation in the Rust core, then the JavaScript and Python implementations, and carrier examples (MQTT and ROS 2 already exist) that carry the same envelope bytes.
* Review by people who build streaming and real-time systems. None has happened.

Until then, an integrator who asks "can I stream over ATEP" gets: each handshake and each command is a single message today, and the patterns above are a proposal.
