# Draft 10 at a glance

Status: a summary written 2026-12-05 from the Draft 10 revision history (`spec/ATEP-Specification-Draft-10.md`, Appendix A) and `docs/draft-10-plan.md`. Draft 10 is a working draft and is not published; Draft 09 is the current published draft and stays unchanged. I read the revision history, the decisions and the plan, not the whole diff between the two drafts, so use the specification itself for exact wording.

## 1. In the working file now

| Change | What it means | Decision |
| --- | --- | --- |
| **Core and profiles** | The core answers who sent a message, whether it was altered, which attestations the sender holds and whether they are revoked. A profile says what a payload means and what a receiver does about it. A profile acts in four places only, and never changes how the core verifies. Section 17 is now "Profiles". | 94 |
| **ATEP-R moved out** | Everything specific to the robotics profile (command classes, claim types, the e-stop exception, the `command-class` header, the three step 1 errors) left the core text for `spec/profiles/atep-r.md` (ATEP-R Draft 00). The core text has no domain nouns outside a few named sections, and a CI script keeps it that way. | 94 |
| **Claim URIs changed** | ATEP-R claim types moved from `https://atep.dev/claims/robotics/<name>` to `https://atep.dev/claims/R/<name>`. The URIs are signed data, so 37 of the 533 vectors of Draft 09 changed. The core namespace now holds seven core claim types only. | 94 |
| **New `profile` header** | An optional protected header `-70015` names the profile the sender applied. The core does not interpret it; a verifier that lacks the profile still verifies the message in full. A wrongly typed or sized value is `bad_header_type` at step 1, so there is no new error code. The result gains a `profile` member and `profile_not_implemented`. Five vectors cover it. | 93 |
| **Several profiles at once** | They act in ascending order of their switch names, only add rejections, requirements and result members. Tested with two toy profiles in `atep-core`; no vector yet. | 95 |
| **A profile may require another** | A profile that creates a group can require ATEP-N: creation is acceptable only after the grant check. | 96 |
| **ATEP-N** (second profile) | `spec/profiles/atep-n.md`, ATEP-N Draft 00: one step 9 requirement for a message that creates a group, and one result member. Rust crate `atep-profile-n` (not published). 26 vectors in two new categories pass in Rust, npm and Python. | 96, 98 |
| **Vocabulary** | The signed part (tag 98) is the "message"; the sealed part (tag 96, one recipient) is the "envelope". Words only: error codes, vector names and code identifiers did not change. | 97 |
| **ATEP-C** | A slot only (chain of custody): identity and scope, no claim types, rules or vectors. | n/a |
| **Vector count and required set** | 591 vectors in 30 categories (533 of Draft 09, 5 for the `profile` header, 26 for ATEP-N, 27 for rules the Draft 10 text added). A verifier of the core alone runs 295; one that also implements ATEP-R runs 338. | 94, 98, 99 |
| **Code** | Rust is split into `atep-core` (with a generic profile interface), `atep-profile-r`, `atep-profile-n` and `atep-vectors`; npm and Python follow. None of this is released. | 94 |

## 2. Candidates, not in the file yet

From `docs/draft-10-plan.md`. Items 11 to 21 are decided and their spec text is written (2026-12-11); items 1 to 7, 9 and 10 are not decided. Status of the file as of 2026-12-12.

| # | Candidate | In the file? |
| --- | --- | --- |
| 1 | Scope statement: ATEP is not limited to AI or bots; any party that can hold keys can use it | yes, written 2026-12-12 |
| 2 | Correct the status text and section 13 to say which release has the Draft 09 rules | yes, written 2026-12-12 |
| 3 | Section 9, "First log operator": say it is a plan if no public log is running | yes, written 2026-12-12 as a plan; the owner confirms that no log runs |
| 4 | Name Solana as the first witness adapter the project intends to build, as a plan; add the question of a post-quantum-ready witness | yes, written 2026-12-12 |
| 5 | Items still open from `draft-09-plan.md` section C stay open | walked 2026-12-12: each is decided or has a gap row; no text |
| 6 | Streaming and sessions: optional `stream-id`, `seq`, `prev` headers, two payload types, an ATEP-R rule against session-keyed motion commands | in part: atomic message sentence and an ATEP-R note written 2026-12-12; the rest waits for a later draft |
| 7 | Bundle location for domain lookups: an optional `bundle-urls` map in the well-known document | yes, written 2026-12-12; vectors and code wait for the demo freeze |
| 9 | Configurable suites | not in this draft; `ATEP-1` is the only suite |
| 11 | The 17th TXT record: a reader reads exactly the first 16 and ignores the rest (decided 2026-12-05); Python to follow, one new vector | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 10 | Tighten unauthenticated bytes: require the recipient's wrapped-key slot to be empty, say which step owns the length of a signature entry's key id, add vectors (from the 2026-12-05 sweep; Python findings 50 and 51) | no |
| 12 | Attestation pool nesting: the written limit of 8 levels is unreachable; the 32-level CBOR bound allows 6, and a seventh is rejected at step 1 (`malformed_cbor`) by both Rust and Python. Make the bound normative, state 6, add two vectors; no code change (decided 2026-12-05) | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 13 | `policy_invalid` position: stays a SHOULD before step 1; Rust and Python differ only when both policy and message are bad, nothing is released either way. Close known gap 23 as a permitted difference; no code, no vector (decided 2026-12-06) | spec text written 2026-12-11; no code and no vector to add |
| 14 | Cycle through succession: reported as `claim_missing`, never `chain_cycle`; Rust and Python identical in 8 test cases. One sentence in section 7, three vectors, close known gap 24; no code (decided 2026-12-06) | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 15 | Alternatives, ties, counting: most rules wins, ties to the first; Rust and Python identical in 7 ATEP-R cases. Three vectors, one sentence, close known gap 7; no code (decided 2026-12-06) | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 16 | Ed25519 `R` edge and hedged ML-DSA: Rust and Python reject five forged signatures and accept 20 of 20 hedged ones. One vector (identity `R` forgery), close gaps 4 and 5; no code (decided 2026-12-06) | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 17 | SRL that fails to load: a configuration error like `policy_invalid`; a results-only API reports `srl_load_failed` with a `cause` (new error code); Python changed to wrap its failure. Rust and Python agreed that nothing is released (decided 2026-12-06) | spec text written 2026-12-11; Python changed 2026-12-12 on the build branch |
| 18 | Bad checkpoint signature inside consistency and split view checks: identical in Rust and Python in 20 cases, `inclusion_proof_invalid` with a step 4 cause. Two vectors, one sentence, close known gap 11; no code (decided 2026-12-06) | spec text written 2026-12-11; vectors added 2026-12-12 on the build branch |
| 19 | Anchors: `log` argument and the integer range: same accept and reject in both; npm rounds integers above 2^53 on read-back. Close known gap 25, state the limit; no code, no vector (decided 2026-12-06) | spec text written 2026-12-11; no code and no vector to add |
| 20 | The alternate payload cipher: the section 6 table offered XChaCha20-Poly1305, which no verifier may accept; the note is removed. No vector changes | spec text written 2026-12-11 |
| 21 | Replay checking by kind of use: a receiver acting on a delivered message MUST check; a stored envelope needs no check; no setting allows replays; ATEP-R always checks `motion`, `actuation`, `maintenance` and `safety`, with a 60 second maximum lifetime and an e-stop rule (agreed 2026-12-11) | spec text written 2026-12-11; vectors and node changes wait for the demo freeze |

Item 8 of the plan is the profile split, which is already in the file (section 1 above).

## 3. Not planned

Renaming the protocol, and a chat or messaging profile (if one is ever written it would start as a design note with its missing properties stated: no forward secrecy, no deniability, no groups, and a signature of about 3.4 KB).

## 4. What it means for someone using ATEP

* **Wire format:** the `profile` header is additive. The one change that touches bytes is the ATEP-R claim URI move, which changes signed data for ATEP-R claims, not the envelope format.
* **Implementations:** Rust, npm and Python pass all 591 vectors that apply to them (570 for npm and Python, with the 21 log and monitor vectors skipped by name).
* **Release:** nothing in Draft 10 is published. Releasing it is a new file plus a revision-history entry, and a publish through the release workflow with a manual approval.
