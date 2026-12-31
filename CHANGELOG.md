# Changelog

All notable changes to the packages of this repository are recorded here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning policy: [`docs/VERSIONING.md`](docs/VERSIONING.md). The specification has its own revision history (Appendix A of the spec); the vectors are versioned with the spec draft.

## [Unreleased]

### Security

* Dependency security fixes (2026-12-31), in the lock file: `hono` 4.13.23 to 4.13.28 (GHSA-fchq-xxfc-3c5m, low, indirect through `@modelcontextprotocol/sdk`) and `ws` (GHSA-8862-65x6-997w and GHSA-25qv-j4h4-x525, high, indirect). `npm audit` reports 0 vulnerabilities.

## [0.1.0-alpha.7] - 2026-12-22

### Changed

* Version `0.1.0-alpha.7`: every crate and package, the lock files and the internal dependency ranges are set to it, and `scripts/release/check-versions.sh` agrees. The previous release, `0.1.0-alpha.6`, was built from earlier code than this one. The copyright holder in the `LICENSE` files and package authors is now Nathan Green; the earlier alpha releases name AIRAD LABS.
* The name (2026-12-22): ATEP stands for Agnostic Trust Envelope Protocol, formerly Autonomy Trust Envelope Protocol. The acronym, wire format, vectors and identifiers are unchanged. Drafts 07 to 09 and the published `0.1.0-alpha` package descriptions still use the old words.
* Draft 10 is the current draft (2026-12-22): the README, the docs index, `SECURITY.md`, `CONTRIBUTING.md`, `CLAUDE.md` and the site (the specification, vectors, profiles, governance and security pages, `llms.txt`, `llms-full.txt`, the claim pages) name it instead of Draft 09. 591 vectors in 30 categories (570 apply to the JavaScript and Python implementations, 21 skipped by name). Draft 10 describes the `ATEP-1` suite only. This release implements the current Draft 10; `0.1.0-alpha.6` implemented an earlier state of it (564 vectors). Drafts 07, 08 and 09 are unchanged.
* Security fixes (2026-12-14). Python verifier: a trust policy rule that named a `root` outside `roots` was accepted and that root trusted; it is now `policy_invalid` at step 9, as section 7 of the spec and the Rust and npm implementations have it. **The published `atep` 0.1.0a6 on PyPI is built from code with this flaw as far as the version number tells (the published file was not inspected)**; the fix is in this release (`0.1.0a7`). Two indirect npm dependencies in the lockfile: `cross-spawn` 7.0.6 to 7.1.2 and `ws` 8.22.0 to 8.23.2 (three Dependabot alerts). Python 608 tests and 543 vectors, `mcp` 69 and MQTT example 5 tests pass.
* Dependency security fixes (2026-10-23), four GitHub Dependabot alerts: `ip-address` 10.7.3 to 10.7.4 (GHSA-rxp7-6hxx-x8q5, indirect, through `express-rate-limit` and `socks`), `body-parser` 2.3.0 to 2.4.0 (GHSA-27r3-jxmh-p828, indirect, through `express`) and `zod` 3.25.76 to 4.6.7 (GHSA-mrhx-c7xc-m3w5), where `@atep/mcp` and the MCP example now depend on `zod ^4.6.6` (a major version; the one place the code changed is `z.record(z.string(), z.any())` for the policy argument of the verify tool). `npm audit` reports 0 vulnerabilities and the `mcp` (69), `examples` (35) and MQTT example (5) tests pass. **The published `@atep/mcp` 0.1.0-alpha.6 still depends on `zod ^3.25.0`**: the fix is in this release, which went through the release workflow, never from an agent session.
* `atep-core`: `Policy.profiles` (a list) replaces `Policy.profile` (one). Several profiles can be installed and switched on at once; they act in ascending order of their switch names, and each can only add rejections, requirements and result members. `profile_not_implemented` lists only switches with no installed profile. Draft 10 section 17 "Several profiles" and decision 95; Rust finding 67. Callers that wrote `profile: Some(&PROFILE)` write `profiles: vec![&PROFILE]`. No vector changed (all 538 pass); five new tests in `atep-core/tests/profiles.rs`. The npm package and Python are unchanged and still apply one profile.
* Vectors for ATEP-N: 26 added after the 538 (unchanged, byte for byte), in two new categories (`atep-n-positive` 8, `atep-n-negative` 18): 564 vectors in 30 categories. Rust passes all 564; npm and Python pass the 543 that apply (the same 21 skipped by name). `@atep/core` types gain `atep_n` and the `unimatrix` result member; Python gains `atep_py.profile_n` and the several-profiles rule, built from the spec and the vectors only (Python findings 48 and 49, decided by the last three vectors: the name limit counts bytes of UTF-8, and the grant data is a closed map; Rust now rejects an unknown member in the grant data, Rust finding 69). Not part of the required set (spec decision 98).
* **The site has no demos any more.** `demo/`, `site/atep.dev/demo/` (the Key Lab page with the Envelope Creator below it), `site/build-demo.mjs`, the `/demo/**` security-policy exception, the demo steps of CI and the release workflow, the demo self-test and the demo styles are removed. The Key Lab and the Envelope Creator continue as the separate project `atep-keylab` (outside this repository), the simulator as `atep-r-sim` and the chat as `atep-chat`. The Key Lab is offered again as a downloadable single HTML file with a published checksum, on its own page of the site; the site check fails if a link to `/demo/` or a WebAssembly allowance in the site policy comes back.
* New on the Key Lab page: the Envelope Creator (`demo/shared/envelope.mjs`, `envelope-ui.mjs`), a test tool shown once keys are saved. It signs a text of up to 1,000 characters with your key and seals it to your own key as one `.atep` file with a chosen expiry (1 minute to never; times shown in UTC and in your own time zone), and opens an envelope file (up to 64 KB) with your key, showing the text as plain text or the exact step and error code of the refusal; a file opened twice on one page is refused as a replay. One file at a time, nothing stored or sent. The unlock dialog moved out of the Key Lab section so both can use it. The demo self-test has 68 checks, including a sweep that flips bits, cuts and randomizes a real envelope and requires a clean answer every time.
* The site now has only the Key Lab (at `/demo/`, renamed "Key Lab" in the navigation, with its text, `llms.txt` and the sitemap). The ATEP-R live simulator (`demo/atep-r/`, hosted at `/demo/atep-r/`) was removed from the repository and the site: it is now the standalone project `atep-r-sim`, outside the repository and not published. The page lost its example cards; `site/build-demo.mjs` only copies the Key Lab modules; the demo self-test has 44 checks (the Key Lab, vault and keystore). `/demo/atep-r/` and `/demo/chat/` go away at the next deploy of the site.
* The browser chat demo (`demo/chat/`, hosted at `/demo/chat/`) was removed from the repository: it continues as the separate `atep-chat` project, outside it. The Key Lab no longer creates a Chat account and its "erase everything" still clears the `atep-*` entries an earlier chat left in the browser. The demo self-test has 131 checks (43 of the chat left with it). The hosted `/demo/chat/` page goes away at the next deploy of the site.
* Words, not bytes: in Draft 10 the signed part is the *message* and the sealed layer is the *envelope* (decision 97). The text of the spec and the profile documents follows it; error codes, vector names and code identifiers keep their old spelling for now.
* New crate `atep-profile-n` (ATEP-N, Nate's Law; `spec/profiles/atep-n.md`, Draft 00; not published): an envelope that creates a group is accepted only from a signer who holds an `N/unimatrix-creator` grant for it (step 9, fails closed on a stale or missing list), result member `unimatrix`. `atep-core`'s `Rule` gained `data_equals` and `data_absent` (set by a profile only). Twelve tests, including ATEP-N and ATEP-R together. The wasm crate and the vector runner install it; the published `atep-cli` does not. 23 vectors (below). Rust finding 68, decision 96: a profile may require another (a profile above ATEP-N may require it).

## [0.1.0-alpha.6] - 2026-10-06

Implements the working Draft 10 of the specification (`spec/ATEP-Specification-Draft-10.md`, not published; Draft 09 is still the current published draft): the protocol is split into a core and profiles, and the seven ATEP-R claim types moved to `https://atep.dev/claims/R/`. Attestations of those claims made under `0.1.0-alpha.5` or Draft 09 do not satisfy this release. Published on crates.io (`atep-core`, the new `atep-profile-r`, `atep-cli`, `atep`), npm (`@atep/core`, `@atep/mcp`) and PyPI (`atep`).

### Specification

* A working Draft 10 (`spec/ATEP-Specification-Draft-10.md`, not published; Draft 09 is unchanged and still the current published draft). It splits the protocol into a core and profiles. The robotics profile ATEP-R, which was section 17, moved to `spec/profiles/atep-r.md` (ATEP-R Draft 00) together with everything specific to it: the command classes, the claim types, the e-stop exception, the header `-70014`, the meaning of the policy member `atep_r`, the three step 1 errors, the `command_class` result member, test cases, a known gap and decisions. Section 17 now defines what a profile is and the four places where a profile acts on verification; the core text has no domain nouns outside the sections that may name one (`scripts/ci/check-core-domain-nouns.mjs` keeps it at zero). `spec/profiles/README.md` defines profiles and `spec/profiles/atep-c.md` is a slot for a possible second profile, not started. **Breaking, before any release: the seven ATEP-R claim types moved from `https://atep.dev/claims/robotics/<name>` to `https://atep.dev/claims/R/<name>`**, so an attestation of such a claim made under Draft 09 or `0.1.0-alpha.5` does not satisfy a Draft 10 verifier (the URIs are signed data). A bare `fleet-member` no longer expands to a claim type; `R/fleet-member` does. The old `/claims/robotics/<name>` URLs of atep.dev redirect. A log's policy attestation lists the seven core claim types in `core-claims` and the claim types of the profiles it admits in the optional `profile-claims`. Draft 10 also specifies the optional protected header `-70015` (`profile`, 1 to 256 bytes of text, reported and never interpreted), the `profile` and `profile_not_implemented` members of a positive result (decisions 93 and 94).
* Vectors: 538 in 28 categories. 37 of the 533 of Draft 09 changed because of the claim URIs (12 `atep-r-positive`, 17 `atep-r-negative`, 2 `attestation`, 2 `retired-positive`, 2 `retired-negative`, 1 `successor-positive`, 1 `successor-negative`); the other 496 are unchanged, byte for byte. Five `profile-header-*` vectors are appended. A verifier of the core alone runs 284 of them, one that also implements ATEP-R runs 324.

### Added

* An optional protected header `-70015` (`profile`) and a `profile` member of a positive result, in Rust (`atep_core::envelope::Headers::profile`, `SignParams::profile`, `Verified::profile`, `atep sign --profile`), in `@atep/core` (`SignOptions.profile`, `Accepted.profile`) and in Python (`sign(profile=...)`, a `profile` member of the result). A `profile` that is not text, is empty or is over 256 bytes is `bad_header_type` at step 1; there is no new error code. Five test vectors are appended after the 533 of Draft 09, which are unchanged byte for byte (538 vectors in 28 categories: `verify-positive/profile-header-reported`, `profile-header-256-bytes`, and `verify-negative/profile-header-not-text`, `profile-header-empty`, `profile-header-257-bytes`). The CDDL gains `profile-uri` and the `profile` member of the result. Not released: no package carries it yet, and Draft 09 verifiers ignore the label.

### Changed

* Rust, breaking before any release: ATEP-R left `atep-core`. A new crate `atep-profile-r` holds the command classes, the claims (`atep_profile_r::claims`, under `https://atep.dev/claims/R/`), `PROFILE`, `enforce` and `HDR_COMMAND_CLASS`; `atep::profile_r` re-exports it. `atep-core` has a generic interface for a profile (`atep_core::profile`: `Profile`, `Requirement`, `EnvelopeView`, `VerifiedView`; `Policy::profile`). `TrustPolicy::atep_r` became `TrustPolicy::profile_switches` (the policy members `atep_*` that are `true`; the policy file member `atep_r` still works). `Verified::command_class` became `Verified::members` (a profile's result members) and `Verified::profile_not_implemented` was added. `SignParams::command_class` became `SignParams::extra_protected`. `ErrorCode::{MissingCommandClass, UnknownCommandClass, AtepRUnencrypted}` became `ErrorCode::Profile(&str)` with the same codes. `atep_core::attestation::claims::robotics` moved to `atep_profile_r::claims`, and a short claim name is expanded without a profile lookup (`R/fleet-member`). `atep_core::vectors` and the `atep-vectors` binary moved out of `atep-core` into the unpublished crate `atep-vectors` (`cargo run -p atep-vectors --bin atep-vectors -- check ../vectors`). The `atep` command line tool and the npm package keep their options (`--atep-r`, `--command-class`, `commandClass`, the policy member `atep_r`).
* The reference log lists the seven core claim types in `core-claims` and the seven of ATEP-R in the new optional `profile-claims` member of its policy attestation, admits `https://atep.dev/claims/R/<name>` and no longer admits `https://atep.dev/claims/robotics/<name>`; its claim directory marks the ATEP-R claim types `status` `profile`, and `GET /claims/R/<name>` replaces `GET /claims/robotics/<name>`.
* The Draft 09 names of the ATEP-R claims are refused with a pointer to the new ones instead of being treated as unknown claim types that nothing satisfies: the `atep attest --claim` option and the rules of a policy file in the CLI, `issueAttestation` and the policy of `verify` in `@atep/core`, and the admission of the reference log (`claim_vocabulary`). `atep_profile_r::legacy_claim_hint` is the helper.
* `@atep/mcp`: the built-in claim table names the ATEP-R claims `R/...`; a resolved claim has `core` false and `profile` `R` for them.

### Fixed

* The live simulator: the table of command classes in the policy panel had its last column squeezed to one word per line at wide widths, because a rule meant for the log table (no wrapping in the second column) applied to every table; it is now scoped to the log. The home page tile named Draft 08 instead of Draft 09.

## [0.1.0-alpha.5] - 2026-10-03

Note: Draft 09 (a published draft, so not edited) says in sections 1 and 13 that no release has its rules; that stopped being true with this release, and the next draft must correct it, as Draft 09 did for Draft 08.

Implements Draft 09 of the specification (`spec/ATEP-Specification-Draft-09.md`, the third public draft; Drafts 07 and 08 are unchanged). `0.1.0-alpha.4` and earlier do not contain the changes below. The wire format and the error codes are unchanged.

### Specification

* Draft 09 (`spec/ATEP-Specification-Draft-09.md`, the third public draft; Drafts 07 and 08 are unchanged). It states the behavior that the 96 vectors added since Draft 08 pin or decided (decisions 84 to 92), corrects the publication status of section 13 and rewrites the known gap table of section 12. See Appendix A of the draft.

### Added

* Eighty-seven more test vectors, after the nine of 0.1.0-alpha.4 (533 vectors in 28 categories in all; the 446 earlier ones are unchanged): twenty-six policy parse vectors for the members of the policy other than `require_anchor` (known gap 23); five candidate and pool vectors (gap 6); six domain record vectors, `require_dnssec` and the 1025th `agents` entry (gap 20); three Ed25519 strict verification vectors (gap 4); five duplicate member name vectors for the well-known document (gap 20); an encrypted anchor, an expired anchor and the integer 2^63 in an anchor record (known gap 25); twelve `registry-endpoint` edges (gap 21); sixteen `log-admission` refusals, also run against the full log of `rust/atep-log` (gaps 12 and 27); seven malformed outer COSE_Encrypt structures (gap 3); four ATEP-R classes that fail closed when no revocation list is cached (gap 8). `vectors/README.md` lists them in its Draft 09 addendum.

### Changed

* A well-known document in which a member name appears twice in one object, at any depth and after unescaping (`agents` and `\u0061gents`), is *invalid* in Rust, `@atep/core` and Python; before, both implementations read the last value. Two parsers can no longer read different documents from the same bytes.

* A `registry-endpoint` URL is refused when it contains any white space, control or format character, ASCII or not (U+00A0, U+2003, U+2028, U+0085, U+200B and U+FEFF are vectors), or an unclosed bracketed host (`https://[`). Before, Rust and `@atep/core` accepted these and Python refused them; all three now refuse (decision 74 of the specification is amended in Draft 09).
* Python: the policy parser checks the type and range of every member of the policy and raises `policy_invalid` (it accepted a negative or text age, `max_depth` 0, a number as a boolean and an unknown `srl` member); the attestation pool counts every inline entry toward its 256 entry cap and is depth first; warnings met in a failed attempt of a rule are kept; a TXT answer that counts but is not DNSSEC validated under `require_dnssec` is *invalid* (it was *unavailable*, which gave *indeterminate*; the state was open in decision 72 and is now decided).
* Python: every structural check of the outer COSE_Encrypt is now a step 1 `malformed_structure` rejection, as section 10 says; it was reported at step 2. An anchor (or any published document) under tag 96 is `2/no_recipient_key`, as section 9 says; it was `1/unexpected_encryption`.

### Tested

* CI now runs the `@atep/core` vector checks and roundtrip tests under Deno 2.9.7 and Bun 1.4.2 (pinned release binaries, SHA-256 checked) on every push, after the Node run. Locally both pass all 488 vectors (467 pass, 21 skipped by name). Chromium and other browsers stay manual.

### Fixed

* The help text of the `atep` command line tool said "Draft 02"; it no longer names a draft.

## [0.1.0-alpha.4] - 2026-10-03

No change to the specification (Draft 08) and no change to the code of the packages: this release adds test vectors and the runtime test notes. It is also the first release published after the registry hardening (trusted publishing only).

### Added

* Nine test vectors, the last nine of the manifest (446 vectors in 28 categories; the 437 earlier ones are unchanged), closing cases of spec section 12 that had none: `srl-context/rt32a-first-list-naming-its-issuer-from-before-its-issue`, `srl-context/rt32b-newer-list-after-reload`, `retired-negative/rt34a-earliest-retirement-decides-after`, `retired-positive/rt34b-earliest-retirement-decides-before`, `retired-negative/rt35-other-store-entries-do-not-stop-the-scan`, `successor-positive/su27-root-claim-inherited-at-max-depth-1` and, for known gaps 9 and 15, `chain-positive/depth-exactly-at-max-depth`, `chain-positive/direct-claim-at-max-depth-1` and `chain-positive/attestation-nonce-in-seen-nonces`. Rust passes all 446; `@atep/core` and the independent Python implementation pass 441 and skip 5 by name, with no code change and no new finding. The published Drafts 07 and 08 still list RT32, RT34, RT35 and SU27 (and parts of rows 9 and 15) as gaps; Draft 09 must say they are closed.

### Tested

* `@atep/core` was run against the vector suite under Deno 2.9.7, Bun 1.4.2 and headless Chromium 131 as well as Node 25 (432 pass and 5 skipped by name in each); `js/README.md` lists exactly what ran and what did not. New: `js/scripts/browser-vectors.mjs`, the browser runner (not part of `npm test` or CI, no new dependency).

## [0.1.0-alpha.3] - 2026-10-03

Implements Draft 08 of the specification (`spec/ATEP-Specification-Draft-08.md`, the second public draft; Draft 07 is unchanged). `0.1.0-alpha.1` and `0.1.0-alpha.2` implement Draft 07 and do not contain these changes. Section 13 of Draft 08 was written before this release and still says that no release has the Draft 08 rule; a published draft is not edited, so the next draft corrects it.

### Changed

* Step 9 of the verification algorithm: when every alternative of a requirement fails and any of them failed with `srl_stale` or `srl_unavailable`, that error is reported (from the first such alternative in listed order) instead of the error of the alternative that satisfied the most rules. In practice an ATEP-R `motion` command from a member holding a `peer-motion`, checked against a stale revocation list, is now rejected with `srl_stale` instead of `claim_missing`. What is accepted or rejected does not change, only which error is reported for a rejection (Rust finding 57, decision 83). Rust, `@atep/core` and the Python implementation all follow.

### Added

* One test vector, `atep-r-negative/motion-member-peer-motion-stale-srl`, the last of the manifest: 437 vectors in 28 categories. The 436 earlier vectors are unchanged. `@atep/core` and the Python implementation run 432 of 437 and skip the same 5 by name.

### Fixed

* The demo and its notes expected `claim_missing` for the peer motion probe under a stale list; they now expect `srl_stale`.

## [0.1.0-alpha.2] - 2026-10-03

The first alpha on npm. The code is identical to 0.1.0-alpha.1; this release exists because the alpha.1 release run could not publish to npm.

### Fixed

* Release workflow: the npm publish step passed the tarball as `tarballs/atep-core-<version>.tgz`. A relative path of that two-segment shape is read by npm as GitHub shorthand (`owner/repo`), so npm tried to reach `ssh://git@github.com/tarballs/...` and failed with exit code 128 before uploading anything. Both the dry run and the publish job now call one script, `scripts/release/npm-publish.sh`, which passes absolute paths, so the two cannot differ again.

### Notes

* `0.1.0-alpha.1` was published to crates.io (`atep-core`, `atep-cli`, `atep`) and PyPI (`atep`) only. It was never published to npm. It stays installable on those two registries and is functionally the same as alpha.2. npm users start at `0.1.0-alpha.2`.

## [0.1.0-alpha.1] - 2026-10-02 (crates.io and PyPI only)

First alpha. Experimental: no independent security audit, the wire format may change in any 0.x release (private-use COSE labels, unregistered media types) and the post-quantum crates it builds on (`ml-dsa`, `ml-kem`) are young. Versions: crates.io and npm `0.1.0-alpha.1`, PyPI `0.1.0a1`.

### Scope

* Implements ATEP Draft 07 (the first public draft), suite `ATEP-1`: quantum-safe hybrid signatures and key exchange (Ed25519 with ML-DSA-65, X25519 with ML-KEM-768, both halves must hold) and offline identification and verification against cached keys, revocation lists and log checkpoints.
* 436 test vectors in 28 categories. Rust passes all 436; `@atep/core` and the Python implementation pass the 431 that do not need a stateful log or monitor and report the other 5 as skipped by name.
* Three implementations: Rust (`atep-core`), JavaScript (`@atep/core`, the Rust core compiled to WebAssembly) and an independent pure Python implementation (`atep_py`).

### Added

* crates.io: `atep-core` (library, plus the `atep-vectors` checker binary), `atep-cli` (installs the `atep` binary: keygen, sign, encrypt, verify) and `atep` (re-exports `atep-core`). Minimum supported Rust version 1.89.
* npm: `@atep/core` (ESM, TypeScript types, WebAssembly; Node, Bun, Deno and browsers) and `@atep/mcp` (read-only MCP server, binary `atep-mcp`), published under the dist-tag `alpha`.
* PyPI: `atep` (import package `atep_py`, Python 3.8 or later, standard library only).
* A release workflow with trusted publishing, and a dry-run mode (`docs/RELEASING.md`).
* An npm workspace at the repository root (`js`, `mcp`, `examples`, `examples/mqtt`) with one lockfile, so that `@atep/mcp` and the examples are tested against the local `@atep/core` build.

### Not included

* `atep-log` (transparency log and `atep-logd` server), `atep-monitor` and `atep-wasm` are not published (`publish = false`); build them from the repository.
* The examples, the demo and the site are not packages.

### Known limitations

* No independent audit; one steward (AIRAD LABS) and no implementation outside the project yet.
* The wire format may change: COSE labels are private-use values, media types and the CBOR tag choice are unregistered, no Internet-Draft has been submitted.
* The Python implementation is slow (pure Python ML-DSA and ML-KEM; about 30 seconds for the vectors), has no log or monitor, and fails closed on `require_anchor` without evaluating it.
* The reference log speaks plain HTTP, keeps keys in files and has no HSM support. No chain adapter exists for optional anchoring.
* `@atep/core` is tested under Node only; Bun, Deno and browser use are not verified. The ROS 2 example has not been run on a ROS 2 install.
* See section 13 of the specification for the open items.

[Unreleased]: https://github.com/atepdev/atep/compare/v0.1.0-alpha.6...HEAD
[0.1.0-alpha.6]: https://github.com/atepdev/atep/releases/tag/v0.1.0-alpha.6
[0.1.0-alpha.2]: https://github.com/atepdev/atep/releases/tag/v0.1.0-alpha.2
[0.1.0-alpha.1]: https://github.com/atepdev/atep/releases/tag/v0.1.0-alpha.1
