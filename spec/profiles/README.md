# ATEP profiles

**Status.** A new structure of the ATEP project, introduced with the working Draft 10 of the core specification. It has not been reviewed by anyone outside the project, and no profile has been through an external review. ATEP is an experimental alpha and has not been independently audited.

## What a profile is

The core specification answers four questions: who sent this, was it altered, what attestations does the sender hold, and are they revoked. A profile answers a different one: what does this payload mean, and what must a receiver do about it.

> Anything that is about the meaning of a payload and what a receiver does about it lives in a profile, not in the core.

A test for any paragraph of the core: if it is about motion, actuation, safety, evidence, custody or another domain, it belongs in a profile.

## What a profile may and may not do

A profile **may** define payload types, claim types, header values, and rules for what a receiver must, should and may do with the structured result of core verification, including fail-closed behavior.

A profile **may not**:

* change how the core verifies a message, or reorder or skip a step of the verification algorithm (section 10 of the core);
* change a message byte, a header label or an error code of the core;
* require a chain, a token, a registry or a log (design commitments, core section 16);
* define a claim about a person, a score, or a way to list an agent's interactions (core section 16).

A receiver that implements only the core verifies every message correctly. It does not interpret what the payload means, and it should say that it does not implement a profile rather than reject the message.

## Required sections of a profile document

1. **Identity.** Name, short code (`R`, `C`, `N`, `U`), URI prefix `https://atep.dev/profiles/<code>/`, the policy switch that turns it on (`atep_<code>`, for example `atep_r`), the claim namespace `https://atep.dev/claims/<code>/`, any protected header label it reserves, draft number, the core draft it requires (`requires: core >= NN`), and the profiles it requires, if any (`requires profiles: N >= Draft 00`; see core section 17, "A profile may require another").
2. **Scope.** One paragraph: the domain, what the profile adds, and what it does not cover.
3. **Payload types.** Each payload type with its CDDL.
4. **Claim types.** Each claim type with its CDDL and its meaning.
5. **Receiver rules.** What a conforming receiver MUST, SHOULD and MAY do with each payload type and claim. A profile acts on verification only in the four places that core section 17 lists: the end of step 1, requirements added to step 9, the check of the `data` of its own claim types, and members of the result. It never alters how the core verifies.
6. **Conformance.** What a verifier claims when it says it implements the profile at a given draft, and the vectors it must pass.
7. **Security considerations.** Only what is specific to the profile; those of the core apply by reference.
8. **Registry.** Which issuers may issue the profile's claims, if the profile restricts that.

## Draft numbers and versions

Each profile has its own draft counter, starting at Draft 00, and names the core draft it requires. A published draft of a profile is not edited, as with the core: a change is a new file or a new numbered revision recorded in the profile.

## Registering a profile

There is no registry service and none is planned (core section 16). A profile is listed here, in this directory, by a change to the repository that follows [`CONTRIBUTING.md`](../../CONTRIBUTING.md). The URI prefix `https://atep.dev/profiles/<code>/` is reserved for the profile and is not served yet. Anyone may write a profile for another domain and publish it elsewhere; being listed here says only that the project has a copy of it.

## Profiles

| Code | Name | Draft | State |
| --- | --- | --- | --- |
| `R` | [ATEP-R, robotics](atep-r.md) | Draft 00 | Everything of the core text that was specific to robotics, moved here from Draft 09 (section 17 and the parts of sections 5, 7, 10, 12 and 20). Claim types at `/claims/R/`. |
| `N` | [ATEP-N, Nate's Law](atep-n.md) | Draft 00 | One rule: a creation message is accepted only from a signer who holds a grant (`N/unimatrix-creator`). Implemented in the Rust crate `atep-profile-n` (not published); library tests and 26 vectors, also passed by the npm package and by Python. PROVISIONAL code. |
| `C` | [ATEP-C, chain of custody](atep-c.md) | none | A slot only. Not started. |
