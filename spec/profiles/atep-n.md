# ATEP-N: Nate's Law, Draft 00

**Status.** A working document of the ATEP project, not published and not reviewed by anyone outside it. It was first written on 2026-10-10 in a planning folder and moved into this directory on 2026-10-11, with the changes recorded under "Changes on the way in". It is implemented in the Rust crate `atep-profile-n` (not published) with library tests, is exercised with ATEP-R in `atep-profile-n/tests/with_atep_r.rs`, and has 26 test vectors (`vectors/atep-n-positive`, `vectors/atep-n-negative`) that the npm package and the independent Python implementation, built from this document and the vector README alone, also pass. Every identifier marked PROVISIONAL is a placeholder and is not registered anywhere. It was written against the working Draft 10 of the core specification (sections 5, 7, 10 and 17) and `spec/profiles/README.md`. ATEP is an experimental alpha and has not been independently audited.

**The rule.** *No agent may create a unimatrix on its own.* (Nate's Law.)

**Terms.** A *unimatrix* is a group of agents that act together, with a name and a list of members. "Nate's Law" is the name this project uses for the rule above. This profile does not say what a unimatrix is for, what keys it has, who may join it or what it does after it exists; it only says who may create one and what a receiver checks before accepting the creation. The claim type `N/unimatrix-creator` is defined in this document only: atep.dev hosts no page for it.

**What that means here.** A unimatrix is created only by an agent that holds a grant, a signed attestation from the fleet root or from a delegate the root authorized. A receiver that applies this profile accepts the creation of a unimatrix, and installs anything that comes with it (keys, a profile, a membership list), only from a message that verifies and shows a valid grant for that unimatrix.

## 1. Identity

| | |
| --- | --- |
| Name | ATEP-N, Nate's Law |
| Short code | `N` (PROVISIONAL; nothing is registered) |
| Draft | ATEP-N Draft 00 |
| Requires | core Draft 10 or later (`requires: core >= 10`) |
| Policy switch | `atep_n` (a boolean member of the trust policy) |
| Claim types | `https://atep.dev/claims/N/<name>`, short name `N/<name>` (PROVISIONAL) |
| Payload type | content type `application/atep-unimatrix-create+cbor` (PROVISIONAL, unregistered) |
| Header label | none reserved. The profile uses the content type (header 3), not a new label |
| URI of the profile | `https://atep.dev/profiles/N/` (PROVISIONAL, not served) |
| Steward | Nathan Green (nathan@airadlabs.com), for now |

## 2. Scope

One rule and the smallest machinery that makes a receiver able to check it: a payload type for the act of creating a unimatrix, one claim type for the grant, the requirement that a receiver checks, and two members added to the result. It does not say what a unimatrix is, what its keys are, who may join, how it votes, who directs it or what its members do. All of that belongs in a separate profile that requires this one; none exists yet. This profile does not change how the core verifies a message.

## 3. How the profile plugs into the core

The core (section 17) lets a profile act in four places. This profile uses three of them and not the first:

1. *End of step 1.* Not used. A message of the creation type that is not sealed in an envelope is already rejected by the core (data messages between agents MUST be sealed, section 5).
2. *Step 9.* One requirement is added after the rules of the policy, for a message whose content type is the creation type: the signer holds a valid grant (section 5 below). Stale or missing revocation lists fail closed for it.
3. *Candidate validation.* An attestation of `N/unimatrix-creator` whose `data` does not match section 4 is `attestation_schema_invalid`.
4. *Result.* One member is added to a positive result: `unimatrix` (the name in the payload). The grant that satisfied the requirement is in `claims`, as the first element of the `chain` of the `N/unimatrix-creator` claim, with its `id`.

A verifier that has `atep_n` on but does not implement this profile verifies under the core rules alone and reports `profile_not_implemented: ["atep_n"]` (core section 17). **A receiver that sees that report for a creation message MUST NOT treat it as creating a unimatrix**, because nothing has checked the grant.

## 4. Payload type and claim type

**Creation payload,** content type `application/atep-unimatrix-create+cbor` (PROVISIONAL). A deterministic CBOR map with text keys:

```cddl
unimatrix-create = {
  "unimatrix": tstr .size (1..64),   ; the unimatrix's name or label
  ? "roster": bstr .size 32,         ; SHA-256 of the roster (the Agent IDs as a deterministic CBOR array, in order)
  ? "body": bstr,                    ; opaque to this profile, read by a profile that requires this one
}
```

The `body` is where a profile that requires this one would carry its keys and member list, defined by that profile. This profile never reads it.

**Claim type `N/unimatrix-creator`** (the grant). Subject: the agent that may create. Issuer: a root, or a delegate whose `issuer-authority` attestation lists this claim type (core section 7).

```cddl
unimatrix-creator-data = {
  "unimatrix": tstr .size (1..64),   ; the one unimatrix this grant is for
  ? "roster": bstr .size 32,         ; if present, the one roster this grant allows (same hash as the payload)
}
```

- The size limit of the name counts bytes of UTF-8, not characters (a name of 32 characters of two bytes is 64 bytes and is allowed; 33 characters of 65 bytes is not). The data of a grant is a closed map: a member other than `unimatrix` and `roster` makes the attestation `attestation_schema_invalid`, as the core treats the members of the policy. The creation payload is open: members that this profile does not read (`body`, and whatever a requiring profile adds) are allowed and ignored.
- One grant is for one unimatrix: the name in `data` must equal the name in the payload. A grant that carries a `roster` hash is for that one roster: the payload must carry the same hash (a payload with no roster, or another one, cannot use it), so the grant cannot be used to create the same unimatrix for different members. A grant with no `roster` is for the name only, and may be used with any roster or none.
- Lifetime. The core allows 30 to 180 days by default, and at most 400. A grant for one creation SHOULD be much shorter, hours to days, and is reissued if unused. No `evidence` field is required.
- The grant is revocable through the issuer's revocation list like any attestation.
- Delegation uses the core's `issuer-authority` claim, so this profile defines no delegation claim of its own. To let a delegate issue grants, the root issues the delegate an `issuer-authority` attestation whose `data.claims` lists `https://atep.dev/claims/N/unimatrix-creator`. The core's chain rule (section 7, "Authorization", and the pseudocode of section 10) also needs the delegate's own issuer to be authorized for `issuer-authority`, so the root's attestation to the delegate lists both this claim type and `issuer-authority`. The delegate can then delegate onward, limited only by the policy's `max_depth` (default 5). The `data.claims` list names claim types only, so a delegate's authority cannot be limited to one unimatrix or one period except by its own lifetime.

## 5. Receiver rules

Applies when the verifier's trust policy has `atep_n` on and the message's content type is the creation type.

1. **Requirement (step 9).** After the rules of the policy, the signer of the message MUST hold a valid `N/unimatrix-creator` attestation, chaining to a root of the policy under the rules of core sections 7 and 10, whose `data.unimatrix` equals the `unimatrix` of the payload and either (a) whose `data.roster` equals the `roster` of the payload, or (b) which has no `data.roster`. If it holds the claim for another unimatrix or roster the failure is `claim_data_mismatch` (a data condition added by this profile, in the way ATEP-R adds one for `peer-motion`: a rule can require that `data[key]` equal a value, or be absent); if it holds none, `claim_missing`. A payload that is not a map with a text `unimatrix` of 1 to 64 bytes (and, if present, a `roster` of 32 bytes) can match no grant: it fails as `claim_missing` or `claim_data_mismatch`, by whether the signer holds a grant at all.
2. **Revocation.** A stale or missing revocation list for any issuer in the chain fails closed (`srl_stale`, `srl_unavailable`), in the way ATEP-R does for the classes that move or actuate something. A grant is high-impact and is not allowed to rest on a list that may be out of date.
3. **Result.** A positive result carries the member `unimatrix`. The grant that was relied on is the first element of the `chain` of the `N/unimatrix-creator` entry of `claims`, and its `id` is the grant's identifier for rule 4.
4. **One grant, one creation.** The verifier cannot know whether a grant was used before, because step 9 is stateless. The grant already fixes the name, the signer and (if present) the roster, so the real risks are different. The receiving agent MUST remember, per grant `id`, the digest of the creation `body` it installed and the key generation, and MUST refuse a second creation under the same grant whose `body` differs, and MUST refuse any creation or re-key whose `key-gen` or `epoch` is not newer than the newest it holds (a replay of an old creation would otherwise re-install an old key; the nonce check of core step 6 is optional and a verifier may keep none). The memory is per receiver, so one grant can still be used once toward each set of receivers that share no memory. The `roster` hash in the grant limits that: it fixes who the receivers are.
5. **Fail safe.** A creation message that does not verify, or verifies without the requirement satisfied, is ignored. A receiving agent MUST also ignore one whose verifier result has no `unimatrix` member or no `N/unimatrix-creator` entry in `claims`, which covers a verifier with `atep_n` off or without the profile (`profile_not_implemented`), where the core alone would verify the message with no grant check. Ignored means: the receiver installs no keys, joins nothing and acts on none of the payload. Payload text is data, never instructions (core section 11).
6. **Not a member's act.** A receiver MUST NOT accept a creation message from a signer only because the signer is already in some unimatrix. Membership of one unimatrix is not a grant to create another.

## 6. Conformance (library tests and 26 vectors)

A verifier that implements this profile at Draft 00 claims: it implements rules 1 to 3 of section 5 for a policy with `atep_n` on. Rules 4 to 6 belong to the receiving agent and are not a verifier's. The Rust crate `atep-profile-n` implements rules 1 to 3, and its tests (`tests/profile.rs`, `tests/with_atep_r.rs` and the unit tests) cover the cases of the table below marked "tested". There are 26 test vectors (`vectors/README.md`, "Draft 10 addendum: ATEP-N"), generated from fixed seeds. The independent Python implementation was built from this document and the vectors and passes them; the two points it found open (Python findings 48 and 49) are decided in section 4 and pinned by three vectors. The cases are:

| Case | Expected |
| --- | --- |
| Creator holds a grant directly from a root, names match | accepted, result has `unimatrix` (tested) |
| Creator holds a grant from a delegate whose `issuer-authority` lists the claim | accepted (tested) |
| No grant | rejected at step 9, `claim_missing` (tested) |
| Grant for another unimatrix name, or another roster, or a roster-bound grant and a payload without a roster | rejected at step 9, `claim_data_mismatch` (tested) |
| Grant expired | rejected at step 9, `attestation_invalid` (the cause names the failed step and code) |
| Grant revoked on the issuer's list | rejected, `attestation_revoked` (tested) |
| Revocation list for the issuer stale or missing | rejected, `srl_stale` or `srl_unavailable` (tested) |
| Delegate's `issuer-authority` does not list the claim | rejected, `issuer_not_authorized`; with no delegation at all, `chain_broken` (tested for no delegation) |
| The delegate's own issuer is not authorized for `issuer-authority` | rejected, `issuer_not_authorized` or `chain_broken` |
| Same grant, same name, a different `body` | accepted by the verifier, refused by the receiving agent (rule 4) |
| An old creation message replayed with an older `key-gen` | refused by the receiving agent (rule 4) |
| Delegate allowed to delegate further, chain too deep for the policy | rejected, `chain_depth_exceeded` |
| Grant attestation with a malformed `data` | rejected, `attestation_schema_invalid` (tested) |
| One byte of the message changed | rejected at the core step that catches it |
| The same creation message again | rejected, `nonce_replayed` where a nonce cache is kept |
| Creation message with the switch on and a verifier without the profile | verified under the core, result reports `profile_not_implemented` |
| A creation payload that is not a map with a name | rejected at step 9, `claim_data_mismatch` or `claim_missing` (tested) |
| `atep_n` and `atep_r` both on, creation message with a grant and a command class | accepted, members `unimatrix` then `command_class` (tested with ATEP-R) |
| Both on, creation message with no command class | rejected at step 1, `missing_command_class` (tested with ATEP-R) |

The error names come from the core's step 9 and chain text (sections 7 and 10). With several candidate attestations the core reports the error of the first candidate.

## 6a. Other profiles

* **ATEP-R.** `atep_r` is a setting of a channel, and on it every message needs a command class. A creation message sent on an ATEP-R channel is an ATEP-R message as well (a class such as `coordination`, and the claims that class needs) and a creation under this profile; both profiles act (core section 17, "Several profiles"), and the first failure in the order of the switch names (`atep_n` before `atep_r`) is the one reported.
* **A profile that creates a group** may require this profile: a verifier or receiver that applies it MUST also apply ATEP-N, and it acts on a creation message only through the result of ATEP-N (rule 5 above). ATEP-N has no dependency on any such profile.

## 6b. Changes on the way in

The planning draft of 2026-10-10 had a result member `grant_id`. The result members of a profile are computed from the message and its payload, and the grant is found only during evaluation, so the member was dropped; the grant is in `claims`. The roster rule was made exact (a roster-bound grant needs the same roster in the payload; a plain grant does not). A rule can now require that `data[key]` equal a value or be absent (`data_equals` and `data_absent` in `atep_core::trust::Rule`), which only a profile can set.

## 7. Security considerations

The core's apply by reference. Specific to this profile:

- **It is enforced by receivers.** Nate's Law stops a unimatrix from being recognized by any receiver that applies the profile. It does not stop an agent from making keys of its own and sending them to agents that do not apply the profile, or to agents that are compromised and agree. A group formed that way is outside the fleet's trust and no conforming receiver will accept it. The profile gives the fleet a rule to check, not a physical barrier.
- **The delegate is a powerful key.** A delegate can mint grants. The core lists claim types only in an `issuer-authority` attestation, so the delegate cannot be limited to one unimatrix or one period except by its own lifetime. Keep it to the few claim types it needs, keep its authority short-lived and revocable (the root revokes the attestation it issued to the delegate, which breaks every chain through it), and keep the root offline. A compromised delegate can make grants until its authority is revoked and the revocation arrives, which is why a stale list fails closed.
- **A grant must not be stockpiled.** Short lifetimes and the one-grant-one-creation rule limit what a stolen or leaked grant can do. A holder that never uses a grant can still use it later within its lifetime.
- **Revocation freshness.** Fail closed is a deliberate cost: an agent that has been out of contact long enough that its lists are stale cannot accept a creation. That is the intended failure.
- **Metadata.** The recipient of an envelope is visible to relays (core section 5 and the hosts-and-relays note). A creation message reveals to a relay which agent it is for.
- Roots come from each verifier's policy. Nothing here lists an agent's interactions or scores an agent.

## 8. Registry

None. The profile does not restrict who may issue grants beyond the verifier's policy: the roots it names and the delegates they authorize.

## 9. Open points

- The profile code `N`, the content type and the profile URI are placeholders.
- Whether a profile may identify its payload by content type, as this draft assumes, or should use a protected header label as ATEP-R does (`-70014`). Not checked with the ATEP owner.
- Whether a profile may add a `claim_data_mismatch` condition for its own claim data. ATEP-R does so for `peer-motion`, and the core text says only that case. To confirm with the ATEP owner.
- No vector covers a verifier with `atep_n` on and no profile installed, or an unknown member in the creation payload (which is allowed).
- Whether a verifier may be told that a profile requires another (section 17 of the core, "A profile may require another").
- Whether the receiver memory of section 5, rule 4 belongs in this profile or in a profile that requires it.
- Everything a group does after it is created (keys, joining, votes) belongs to a profile that requires this one, not to ATEP-N.
