# Draft 09: what it has to decide

Status: a plan and a set of proposals, not a draft and not decided. Draft 09 will be a new file, `spec/ATEP-Specification-Draft-09.md`; Drafts 07 and 08 stay as published. Every item below has a vector, a finding or both; the behavior of the three implementations already follows the proposal unless the last column says otherwise.

Sources: `docs/implementation-findings/rust-findings.md` (58 to 66), `docs/implementation-findings/python-findings.md` (45 to 47), "Draft 09 addendum" in `vectors/README.md`, and section 12 (known gaps) and section 20 of Draft 08.

## A. Text that follows the vectors (no new behavior)

| # | Item | Proposal | Implementations |
| --- | --- | --- | --- |
| A1 | Section 13 says no release has the Draft 08 rule | Correct it: `0.1.0-alpha.3` and later have it | n/a |
| A2 | Known gaps 1, 2, 3, 4, 6, 8, 9, 12, 15, 20, 21, 23, 25 and 27 are partly or wholly closed | Rewrite the table of section 12: remove what has vectors, keep what has none (see C) | n/a |
| A3 | Encrypted anchor (decision 64, row 25) | Keep `2/no_recipient_key`; add the vector names | Python fixed |
| A4 | Malformed outer COSE_Encrypt (row 3) | Keep the text of step 1 (tag 96); add the vector names | Python fixed |
| A5 | Fail-closed ATEP-R classes with no list (row 8) | Keep section 17; add the vector names | all agree |
| A6 | Record integers 0 to 2^63-1 (decision 79) | Add the 2^63 vector; say the top value has no vector (finding 58) | all agree |
| A7 | Ed25519 strict verification (row 4) | Add the three vectors; say what is still untested | all agree |
| A8 | Every member of the policy: type and range (decision 77) | Add the 26 vectors | Python fixed |

## B. Decisions this draft takes (behavior or text that was open)

| # | Item | Proposal and reason | Implementations |
| --- | --- | --- | --- |
| B1 | `registry-endpoint` URL: non ASCII white space, control and format characters, unclosed bracketed host (decision 74, finding 59) | Refuse them. A no-break space or zero width character makes two URLs look alike. Name the Unicode version used for format characters (15) | Rust and npm changed; Python already did |
| B2 | `require_dnssec`: state of a TXT answer that counts but is not validated (decision 72, finding 62) | *invalid* (so *not bound*), not *unavailable*: a retry changes nothing. No counting record means *absent* | Python changed |
| B3 | The attestation pool (section 7, finding 63) | Every inline entry counts toward the 256 cap, attestation or not; warnings met by a failed candidate stay in the result | Python changed |
| B4 | A resubmitted identical SRL at a log (finding 60) | A submission already in the log is a duplicate (`200`), answered before the admission table; `srl_rollback` is for a different list with a sequence that is not higher | Rust: log yes, bare admission check no; no vector |
| B5 | Admission of a submission that does not decode at step 1 (decision 80, gap 27) | Say that `verification_failed` at step 1 comes first whatever the content type says (vector `adm05a`); the content type refusals apply to a structurally valid envelope | Rust follows; Python has no log |
| B6 | Where `policy_invalid` is raised (decision 77) | Before step 1: a configuration error does not depend on the message | Rust and npm yes; Python not separated by a vector, so unknown |
| B7 | Integers above 2^53-1 in vectors (finding 58) | Say that no vector uses one, so that every JSON reader can read the whole suite; do not add BigInt entry points yet | n/a |
| B8 | Duplicate member name in a well-known JSON document | Refuse the document (*invalid*) instead of last value wins, so that two parsers cannot read different documents | Done: Rust and Python changed, five vectors (Python finding 47, Rust finding 66) |
| B9 | The required set for a verifier (265 of 437 in Draft 08) | Add the new vectors that apply to every verifier: `srl-context` (2), `retired-*` (3), `successor-positive` (1), `chain-*` (8), `verify-negative` (10), `atep-r-negative` (4), `require-anchor` (26): 54 more, 319 in all of 533. `log-admission`, `registry-endpoint`, `domain-binding` and `anchor-*` stay per function | n/a |

## C. Left open on purpose

* The 17th TXT record: Rust ignores it, Python reads it; the text allows both ("at least 16").
* The nesting bound of the attestation pool (8 levels): no vector pins whether the inline array is level 0 or 1 (Python finding 46).
* A cycle through succession (gap 24), ties between alternatives (gap 7), SRLs that fail to load (gap 10), hedged ML-DSA inputs (gap 5), the log API, most monitor alerts, log key rotation, M5 anchoring evaluation, a public suffix check, fetcher duties (redirects, non public addresses).
* A small order or non canonical R with a normal Ed25519 key.

## D. After the text

Draft 09 itself says in sections 1 and 13 that no release has its rules. That stopped being true with `0.1.0-alpha.5`. A published draft is not edited, so a Draft 10 must correct it (the same correction Draft 09 made for Draft 08), and until then the changelog records it.

* Write Draft 09 as a new file; update Appendix A (revision history), sections 12, 13 and 20, `spec/schemas/atep.cddl` (the policy members and the URL rules in comments), the site specification page, `llms-full.txt` and the version notes.
* Record the date and the number of vectors in each place that counts them (`node scripts/ci/vector-counts.mjs` checks the READMEs).
* A package release (`0.1.0-alpha.5`) after Draft 09, so that the published code and the published draft agree.
