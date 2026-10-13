# ATEP-C: chain of custody (not started)

**Status: not started.** This file is a slot, so that the structure of [`README.md`](README.md) has a second entry. It contains only the Identity and Scope sections. No payload type, claim type, receiver rule or vector exists, and nothing here is specified. Whether to build it is a decision that has not been made. ATEP is an experimental alpha and has not been independently audited.

## 1. Identity

| | |
| --- | --- |
| Name | ATEP-C, chain of custody |
| Short code | `C` |
| Draft | none |
| Requires | core Draft 10 or later, once published |
| URI prefix | `https://atep.dev/profiles/C/`, reserved and not served |

## 2. Scope

ATEP-C defines custody events for digital evidence: a payload type recording the hash of an item, the previous custody message, the handling system's Agent ID and the operator identifier it asserts; claims for evidence-handling systems and accredited laboratories; and receiver rules for verifying an unbroken chain. The subject of every message is a system or device, never a person; the human operator is a claim inside an attestation issued by the responsible organisation. ATEP-C does not define admissibility; it makes the custody record tamper-evident and independently verifiable.

## Direction on the operator identifier (for review, not specified)

The record has to say who handled an item, and the signing system alone cannot say that: an officer, a medic or another person acts through the system. Core section 16 says that agents and organizations are subjects and never individuals, with no per-person claim type. The direction that keeps to both:

* **Payload data, not a claim.** The operator identifier is a member of the custody payload that the system signs. The subject of every message and attestation stays the system or the organization. No attestation has a person as its subject.
* **Opaque and scoped to the issuing organization.** It is an identifier that the responsible organization assigns (a badge number, a staff number or a pseudonym), meaningful only to that organization. It is never a name and never a global identifier, and ATEP has no lookup for it. Only the organization can map it to a person, through its own records and its own legal process.
* **Limit linking.** The same identifier on many messages lets anyone holding them link one person's activity. Scoping it per organization, or per case, limits that. A salted commitment to the identifier, opened only when needed, would limit it further; whether to specify one is a later design choice.
* **Say what ATEP does not prove.** ATEP proves that the system signed the record and that the organization vouches for the system. It does not prove that the person was the operator. The identifier is an assertion by the handling system, and the profile must say so.
* **Review before it becomes a draft** (the questions we would put to reviewers are item 9 of [`docs/call-for-review.md`](../../docs/call-for-review.md)). An operator identifier is likely to count as personal data in many jurisdictions even when it is pseudonymous. Evidence law and privacy law differ by place, and the project has no authority on either. A review by someone who builds evidence systems and someone who knows the privacy law that applies is needed before the slot becomes a draft.
