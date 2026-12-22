# Hosts and relays: a design note

**Status of this note.** This is a design discussion, not part of the specification and not a profile. Nothing here is implemented, vectored or tested, and no router, host or relay has been built or run to check it. It was written by the ATEP project and has not been reviewed by anyone who builds routers, flight software or message brokers. It is a candidate for a short non-normative note in a later draft (Draft 10 is not published yet), and the published drafts are not changed by it. ATEP is not independently audited.

The question: a machine that hosts agents (a satellite, a robot, a gateway) receives many kinds of traffic. How does it recognise an ATEP envelope, and how does it decide whether the envelope is for one of its own agents or is only passing through?

The spec says ATEP defines no transport and no discovery (section 1). So this is advice for host builders, built on what the wire format already makes visible. The references are to Draft 10 (working).

## 1. Recognising an envelope

Two cheap signals, neither of them trusted:

* **A carrier label**, if the carrier has one (a media type, a topic, a port, a message type). It is only a hint about where to send the bytes. Carrier metadata is never trusted (CLAUDE.md, spec section 11).
* **The first bytes.** Every message and every envelope is strict deterministic CBOR (section 5). An envelope (the sealed layer) starts with CBOR tag 96 and a four element array, `D8 60 84`. A bare signed message starts with tag 98, `D8 62 84`. A router can test those three bytes with no keys and no state.

A match means "probably ATEP, hand it to the ATEP reader". It proves nothing. The reader's strict decode (verification step 1) is the real test, and an item that fails it is dropped, never repaired (section 10). A mismatch on the first bytes means the router should not treat the item as ATEP, whatever the label says.

## 2. Relay or consume

An encrypted envelope names its recipient in the clear. The outer COSE_Encrypt recipient structure holds `kid`, the recipient's Agent ID, 32 bytes (section 5, "Envelope wire format"). Reading it needs no decryption and no private key.

* `kid` equals an Agent ID this host serves: give the envelope to that agent's verifier. The verifier runs the full algorithm of section 10, and a wrong `kid` there is the error `not_addressed_to_recipient` at step 2.
* `kid` is anyone else's: forward the bytes untouched. Do not verify. The host could not read the signature anyway, because ATEP signs and then encrypts.

A host with several agents keeps the set of their Agent IDs and routes on `kid`. A host that serves none and is only a relay needs no keys at all.

Bare signed messages (tag 98) have no recipient. Only four content types may appear that way: attestations, revocation lists (SRLs), checkpoints and anchors (section 5, "Encryption rule"). The content type is in the protected header, so a host can read it and send those to its cache and update path (issuer keys, SRL cache, log checkpoints). It still verifies them at step 1 to 8 before it trusts them, like anything else.

## 3. What a relay does not do

* **It does not verify, re-sign, wrap or rewrite.** The bytes that leave are the bytes that arrived. That is what makes the envelope carrier agnostic and lets a receiver verify it end to end.
* **It does not need to understand the payload,** and cannot. A relay of an envelope sees the recipient, the size and the time. It does not see the sender, the content type or the payload.
* **It may drop on a failed strict decode,** and may rate limit. That is the whole of what it should judge.

## 4. Open points

* **The recipient is visible.** Anyone who can see the bytes on a link learns which Agent ID an envelope is for. That is what makes routing possible without keys, and it is a metadata leak. Section 16 commits ATEP to minimal disclosure and rules out an API that lists an agent's interactions, so a relay should not keep a log of which `kid` it forwarded where beyond what it needs to operate. The spec does not say so yet; a non-normative note could. Whether the leak matters for a given deployment is for the people who run it to decide.
* **No rule makes a relay forward by `kid`.** Nothing in the spec requires it. This note is advice.
* **A misaddressed envelope has no vector for the router case.** `not_addressed_to_recipient` is covered at step 2, but not "a host that serves none of the IDs forwards instead". A router rule is not a verification result, so it may belong to a profile or to a note, not to a vector.
* **Hosts with one reader and many carriers** need the same rule on every carrier. The carrier examples (`examples/`) verify with a trust policy on every inbound message, and none of them is a relay; the ROS 2 example is unrun.
* **Sniffing in a mixed stream** can be fooled by data that begins with the same three bytes. The reader's decode settles it, at the cost of one failed decode per false match.

## 5. If this goes into a draft

Suggested wording, non-normative, in Draft 10 section 5 or the dev docs: the two recognition signals of section 1, the `kid` rule of section 2, "a relay forwards the bytes unchanged" and "a relay does not log recipients". Each of these would then be checked against the code before it was written down as fact: the first bytes against the Rust and Python encoders, and the `kid` position against the vectors.
