# ATEP-R: the robotics profile, Draft 00

**Status.** A working document of the ATEP project, not published and not reviewed by anyone outside it. ATEP-R Draft 00 is made of two things that were moved here from the core specification, Draft 09, without being rewritten: the whole of section 17, and the other places of the core text that were specific to ATEP-R (the header `-70014`, the policy member `atep_r`, three step 1 errors, a result member, the claim types, a paragraph on `retired`, test cases, a known gap and decisions). They are under "Moved text" and "Moved from the core text" below. The only change of substance is that the claim types moved from `https://atep.dev/claims/robotics/<name>` to `https://atep.dev/claims/R/<name>`; where the moved text says `robotics/` or `https://atep.dev/claims/robotics/`, read `R/` and `https://atep.dev/claims/R/`. Where this file and Draft 09 differ, Draft 09 is the published text. ATEP is an experimental alpha and has not been independently audited.

## 1. Identity

| | |
| --- | --- |
| Name | ATEP-R, the robotics profile |
| Short code | `R` |
| Draft | ATEP-R Draft 00 |
| Requires | core Draft 10 or later (`requires: core >= 10`) |
| Policy switch | `atep_r` (a boolean member of the trust policy) |
| Claim types | `https://atep.dev/claims/R/<name>`, short name `R/<name>`; `operator` is the core claim |
| Header label | `-70014` (`command-class`, PROVISIONAL like the labels of the core) |
| URI of the profile | `https://atep.dev/profiles/R/`, reserved and not yet served (the value of the header `profile`, `-70015`, for a message that names it) |
| Steward | Nathan Green (nathan@airadlabs.com), for now |

## 2. Scope

Fleets of robots and other autonomous machines, where a spoofed or altered message can cause physical harm. ATEP-R adds a requirement that messages be sealed in an envelope, seven command classes carried in the protected header, the claims a sender must hold for each class, what a receiver does when a revocation list is stale or missing, and the e-stop exception. It does not define the format of a command or telemetry payload, motion planning, or the standards that a safety certifier applies; it does not change how the core verifies a message.

## How the profile plugs into the core

The core (section 17 of the core specification) lets a profile act in four places. ATEP-R uses them like this, and nowhere else:

1. *End of step 1.* When the policy has `atep_r` on, a message that is not sealed in an envelope is rejected `atep_r_unencrypted`; one without the header `-70014` is rejected `missing_command_class`; one whose class is not one of the seven is rejected `unknown_command_class` (and a class that is not text is `bad_header_type`). The checks are made in that order, on the inner message for tag 96, after every core check of step 1, and the rejection is reported at step 1.
2. *Step 9.* One requirement is added after the rules of the policy: the alternatives of the minimum-claims table of the class (under "Moved text", "Enforcement"), with the revocation list behavior of the class and, for an e-stop, ignoring the expiry of the attestations relied on. The class and whether the payload is an e-stop are read from the verified message; the receiver's Agent ID is that of the recipient identity that opened it.
3. *Candidate validation.* An attestation of `https://atep.dev/claims/R/safety-certified` without `evidence` is `attestation_schema_invalid`, like `audited` in the core.
4. *Result.* The member `command_class`, the text of the header `-70014`, is added to a positive result.

A verifier that does not implement ATEP-R but has `atep_r` on verifies under the core rules alone and reports `profile_not_implemented: ["atep_r"]` (core section 17).

## 3 to 8. Where the template sections are

| Template section | Where |
| --- | --- |
| 3. Payload types | "Command classes" (the seven classes; the class is a header value, not yet a registered payload type) |
| 4. Claim types | "Claim vocabulary", "`peer-motion`", and "Claim types" under "Moved from the core text" |
| 5. Receiver rules | "How the profile plugs into the core", "Encryption is REQUIRED", "Sessions", "Enforcement", "E-stop recognition", "Fail-closed and fail-open classes", "Result order", "Fail-safe behavior" |
| 6. Conformance | "Conformance" under "Moved from the core text": the 40 vectors whose policy has `atep_r` on, and the cases |
| 7. Security considerations | the core's apply (section 11); "`retired` and ATEP-R" under "Moved from the core text" |
| 8. Registry | none: the profile does not restrict who may issue its claims |

## Replay checking (Draft 10)

This is a receiver rule, not a step of the core, and it adds no error code. The rule and its numbers (60 seconds, the lost list rule, the e-stop rule) were agreed in review on 2026-12-11; no vector tests them yet (core section 14).

A receiver that applies ATEP-R MUST check every message of the classes `motion`, `actuation`, `maintenance` and `safety` for replays (core section 10, step 6), and it has no setting that turns this off. A message of those classes MUST carry `expires-at`, and a receiver rejects one whose lifetime (`expires-at` minus `issued-at`) is longer than 60 seconds. A receiver that has lost its seen nonces, for example after a restart, rejects those classes until it has been running for the longest lifetime plus the allowed skew, or has restored the nonces from storage.

An e-stop (see "E-stop recognition") is replay checked like the others, with one rule of its own: when the receiver cannot check (its list is lost or cannot be consulted), it acts on the e-stop, because stopping is the safe direction. The short lifetime limits what a replayed e-stop can do.

The classes `telemetry`, `sensor` and `coordination` follow the core rule for a delivery (core section 11, "Replay").

## Sessions have no wire format yet (Draft 10)

The "Sessions" paragraph of the moved text below describes session keys under AES-256-GCM. No wire format, header label, payload type or vector for it exists, no implementation of this repository has it, and nobody can claim to implement it. Until it is specified, every ATEP-R message is an individual signed message sealed in its envelope. A design discussion is in `docs/streaming-and-sessions.md`.

## Moved text (Draft 09, section 17, unchanged)

Section numbers in this text are sections of the core specification, in the numbering of Draft 09.

ATEP-R is the first profile of the protocol and the project's primary use case: a trust envelope for autonomous robot fleets, where a spoofed or altered message can cause physical harm. The core protocol stays general; ATEP-R adds required encryption, a command-class rule, a claim vocabulary for fleets, and guidance for constrained hardware and fleet transports.

**Encryption is REQUIRED.** Every ATEP-R message carrying commands or telemetry MUST travel in an envelope: sign-then-encrypt (COSE\_Encrypt wrapping COSE\_Sign). Encryption is end-to-end between the sending and receiving agents, so relays, base stations, mesh nodes and cloud brokers cannot read the content. Link-level TLS MAY be used in addition but never instead.

**Sessions.** Two agents establish a session key once with the hybrid KEM (X25519 + ML-KEM-768), then protect each message with AES-256-GCM under that key. Sessions re-key every 15 minutes or 2^20 messages, whichever comes first. Fleet-wide broadcast uses a group key distributed by the fleet controller inside individual envelopes, rotated whenever a member leaves or is revoked.

**Command classes.** Payloads are tagged with a class in the protected header under label `-70014` (command-class), a text value from the table below that is REQUIRED in every ATEP-R message, and each class has a minimum claim requirement that a conforming ATEP-R verifier MUST enforce:

| Class | Examples | Minimum claims on the sender |
| --- | --- | --- |
| `telemetry` | position, battery, status | `fleet-member` |
| `sensor` | lidar, camera, detections | `fleet-member` + `sensor-source` |
| `coordination` | task claims, path reservations | `fleet-member` |
| `motion` | waypoints, velocity, path updates | `fleet-controller` or `fleet-member` with `peer-motion` delegation |
| `actuation` | arms, tools, payload release | `fleet-controller` + `safety-certified` |
| `safety` | emergency stop, geofence updates | `safety-authority`; e-stop MUST be accepted from any `fleet-member` with `safety-certified` |
| `maintenance` | firmware, configuration, key rotation | `maintenance-authority` |

**Enforcement.** ATEP-R is a setting of the verifier for a channel (the `atep_r` member of the trust policy, section 7), not something a message can claim: an attacker could simply omit the class header, so the message cannot say whether it is ATEP-R. Under it, step 1 additionally rejects, after every core check and on the inner message for tag 96, a message that is not sealed in an envelope (`atep_r_unencrypted`), that has no `-70014` header (`missing_command_class`) or whose class is not one of the seven (`unknown_command_class`); and step 9 evaluates, after the rules of the policy, the requirement of the message's class, with the same chain rules, roots and SRL handling as any rule (sections 7 and 8). The requirement of each class is exact:

| Class | Required (alternatives separated by `or`) | SRL stale or missing |
| --- | --- | --- |
| `telemetry` | `fleet-member` | warning |
| `sensor` | `fleet-member` and `sensor-source` | warning |
| `coordination` | `fleet-member` | warning |
| `motion` | `fleet-controller`, or `fleet-member` and `peer-motion` whose `data.peers` contains the receiver | fail closed |
| `actuation` | `fleet-controller` and `safety-certified` | fail closed |
| `safety`, e-stop | `safety-authority`, or `fleet-member` and `safety-certified`; attestation expiry is ignored | warning |
| `safety`, other | `safety-authority` | fail closed |
| `maintenance` | `maintenance-authority` | fail closed |

**E-stop recognition.** The payload is opaque to ATEP, so recognition is a convention on the `safety` class: a message with `command-class` `safety` whose payload decodes to a CBOR map containing the text key `command` with the text value `e-stop` is an e-stop. A payload that does not decode, or any other `safety` payload (a geofence update, for example), is an ordinary safety command and needs `safety-authority`. The exception for e-stops covers claim expiry only: while the e-stop requirement is evaluated, the `expires-at` of the attestations involved is not compared with the clock at step 5. Everything else is enforced: signatures, the 400 day lifetime maximum, revocation by SRL (so a revoked `safety-certified` attestation still fails), authority chains, the `issued-at` skew and the message's own `expires-at`. Retirement is not expiry: an e-stop signed by an identity that has retired (section 7), with `issued-at` at or after the retirement, is rejected at step 8 like one from a revoked identity.

**`peer-motion`.** The claim's `data` is `{"peers": [* Agent ID as bstr of 32 bytes]}` and the delegation counts when the receiving agent is listed. The receiver is the verifier's own Agent ID, that is, the recipient identity that opened the envelope; a verifier without one cannot offer the `peer-motion` alternative (an ATEP-R message always travels in an envelope, so this does not arise). A `peer-motion` attestation that does not list the receiver fails with `claim_data_mismatch`.

**Fail-closed and fail-open classes.** On a stale or missing SRL the classes `motion`, `actuation`, `maintenance` and non e-stop `safety` fail closed, and `telemetry`, `sensor`, `coordination` and e-stop continue with a warning. The mode of the class replaces the `srl` setting of the policy, both for stale and for missing lists, for every issuer in the chain of the class requirement; the rules of the policy keep the configured setting. When a class has alternatives (`motion`, and `safety` for an e-stop) and every one fails, a stale or missing list is what the rejection reports (`srl_stale` or `srl_unavailable`, section 10, step 9), not the `claim_missing` of an alternative the sender does not hold. A fail-closed class therefore also fails when an issuer's list has never been fetched, so a robot must hold fresh lists for the chain issuers of the classes it acts on.

**Result order.** The result lists the claims that satisfied the rules of the policy first, then the claims of the satisfied alternative of the class requirement in their listed order, and carries the class as `command_class`.

**Claim vocabulary** under `https://atep.dev/claims/R/`:

| Claim | Issued by | Asserts |
| --- | --- | --- |
| `fleet-member` | Fleet controller | Subject belongs to the named fleet |
| `fleet-controller` | Fleet operator (root) | Subject may issue motion and coordination commands for the fleet |
| `safety-certified` | Safety certifier | Subject's software and hardware passed the named standard (for example ISO 10218, ISO 3691-4, UL 3100) on the given date; evidence hash required |
| `sensor-source` | Fleet controller or vendor | Subject's named sensors are calibrated and trusted |
| `safety-authority` | Fleet operator | Subject may issue e-stops and geofence changes |
| `maintenance-authority` | Fleet operator | Subject may push firmware, configuration and key rotation |
| `peer-motion` | Fleet controller | Subject may send motion commands to the listed peers (for cooperative tasks); `data.peers` lists them |
| `operator` | Fleet operator | Subject is operated by the named legal entity (from the core set) |

**Constrained hardware.** What has been measured: the npm package (the Rust core compiled to WebAssembly) running under Node 25 on one development machine verifies a signed trust document in about 0.9 ms and a sealed message with an attestation chain and a trust policy in about 2.6 ms, so about 1 to 3 ms per verify (`js/README.md`). No native timing is stated in this repository. The reference implementation has not been run on constrained hardware: it has not run on a Cortex-M4 or on a Jetson, and it is standard Rust and WebAssembly, not a `no_std` build. Figures for such hardware are unmeasured estimates: ML-DSA-65 verification on a Cortex-A or Jetson class computer is estimated at around 1 ms, and on a Cortex-M4 at tens of milliseconds, and an implementer should measure before relying on either. Robots cache issuer keys, revocation lists and log checkpoints locally and refresh them when connectivity allows, so verification does not depend on the network at the moment of use, provided the caches were filled earlier and the lists are not stale (a stale list fails closed for motion and actuation, section 8). A minimal sealed telemetry message is about 5 KB (about 4.7 KB signed plus about 1.25 KB of encryption overhead, less a small payload; about 6 KB with a 1 KB payload); on links where that matters, the sender omits inline attestations after the first exchange and the receiver uses its cache.

**Transports.** ATEP-R defines adapters for ROS 2 (a ROS 2 message type wrapping the envelope bytes, usable with any DDS vendor), MQTT (the envelope as payload, topic conventions for fleet, unit and class), and a plain UDP framing for radio links. The envelope is identical across all three. The adapters are specified here. Examples exist for MQTT (tested against an in-process broker) and ROS 2 (a message definition and rclpy nodes that have not been run against a ROS 2 install); the UDP framing is not implemented (section 13).

**Fail-safe behavior.** A robot that cannot verify a motion or actuation command MUST ignore it and continue its last safe behavior, and the same holds for any ATEP-R message that is rejected. An e-stop that verifies MUST be honored even if the sender's other claims have expired. A stale or missing revocation list makes motion, actuation, maintenance and non e-stop safety commands fail closed; telemetry, sensor, coordination and e-stop continue with a warning (see "Fail-closed and fail-open classes" above).

**Demonstration.** A simulator of this profile exists as a separate project, `atep-r-sim`, outside this repository and not published (it was hosted at atep.dev/demo/atep-r/ until 2026-10-12). It is four simulated units on a map exchanging real sealed envelopes: Unit 1 is the fleet controller, Units 2 and 4 are certified members and Unit 3 is a member whose keys are revoked mid-run. The viewer sees messages as unreadable ciphertext in flight, Unit 3's motion commands rejected with the failing step and error code named, and the fleet continuing safely. A controller-offline mode shows the certified members verifying each other and coordinating directly with the attestations and revocation lists they saved earlier, while messages to and from the controller are not delivered, and shows the limit of that: a revocation published while the controller is offline is not seen until the controller returns. Every key, attestation, revocation list, message and verification is real (the reference verifier compiled to WebAssembly); the map, the movement, the clock, the controller outage and the certified status of the units are simulated. Units are presented as a generic autonomous fleet.

## Moved from the core text

These are the pieces of the core text of Draft 09 that were specific to ATEP-R, moved here. Section numbers are those of the core specification.

### Header (core section 5)

| Label | Name | Value |
| --- | --- | --- |
| -70014 | command-class | text, one of the ATEP-R command classes; optional in the core, REQUIRED in ATEP-R messages |

### Policy member (core section 7)

| Member | Type | Meaning |
| --- | --- | --- |
| `atep_r` | boolean | Treat the channel as ATEP-R (section 17). Default false |

### Claim types (core section 7)

The claim types of ATEP-R are the seven of the table of "Claim vocabulary" above, under `https://atep.dev/claims/R/` (`operator` is the core claim). Data layout: free map, except `peer-motion`: `{"peers": [* Agent ID as bstr of 32 bytes]}`, REQUIRED for the ATEP-R `motion` rule. The `peer-motion` rule is a data condition of a rule of the trust policy (core section 7): the receiver's own Agent ID must be among `data.peers`; a failure is `claim_data_mismatch` at step 9. `safety-certified` REQUIRES the `evidence` field (core section 7, "Evidence requirement"), and an attestation of it without `evidence` is `attestation_schema_invalid`. In a policy a claim type is written with its short name `R/<name>` or its full URI; a bare `fleet-member` is not a short name.

### The step 1 checks (core section 10, step 1)

Then, only when the verifier treats the channel as ATEP-R, in this order: the message is sealed in an envelope, `command-class` is present, and its value is one of the seven classes. The ATEP-R checks come after every core check, and for tag 96 they apply to the inner message, so a bare ATEP-R message with a data content type reports the encryption rule first.

| Step | Code | Meaning |
| --- | --- | --- |
| 1 | `atep_r_unencrypted` | ATEP-R channel, message not sealed in an envelope |
| 1 | `missing_command_class` | ATEP-R channel, no `-70014` header |
| 1 | `unknown_command_class` | ATEP-R channel, class is not one of the seven |

### The result (core section 10, "Result")

A positive result carries `command_class` (the text of the header `-70014`) when the policy has `atep_r` on and the header is present.

### `retired` and ATEP-R (core section 7)

Step 8 runs before step 9, and the e-stop exception of this profile is an exception for claim expiry only. An e-stop signed by a retired identity with `issued-at` at or after its retirement is therefore rejected at step 8, like one signed by a compromised identity, and the robot keeps its last safe behavior. An e-stop whose attestations were issued by a retired issuer before its retirement passes when they are otherwise valid; the SRL behavior of the class applies to that issuer as to any other (the e-stop continues with a warning when the issuer's last list is stale, `motion`, `actuation`, `maintenance` and other `safety` commands fail closed with `srl_stale` or `srl_unavailable`). A retirement held only in a local store has no freshness signal, so a fleet operator SHOULD also list a retired unit in its own SRL, whose staleness a robot does notice.

### Conformance

The vectors whose policy turns `atep_r` on need this profile: the 12 of `atep-r-positive` and the 21 of `atep-r-negative`, and 7 more that use it with other features: 2 `retired-positive`, 2 `retired-negative`, 1 `successor-positive`, 1 `successor-negative` and 1 `anchor-not-supported` (40 in all). They are checked with the profile installed and the policy member `atep_r` on. The two `require-anchor` vectors that list `atep_r` among the members of a policy only test that the core accepts a profile switch. A verifier of the core alone skips the 40 by name; a verifier that claims ATEP-R passes them all.

### Cases

The cases of core section 12 that involve ATEP-R. The vector of each is named for its number.

| Case | Inputs | Expected |
| --- | --- | --- |
| RT26 | ATEP-R; signer X holds `fleet-member` and `safety-certified` from a trusted root; class `safety`, payload `{"command": "e-stop"}`; store: R; E(1799999000) | `8/signer_revoked` (the e-stop relaxation covers claim expiry only) |
| RT27 | as RT26 with E(1799989999) | accept, claims reported |
| RT28 | ATEP-R `motion` from Y; Y's `fleet-controller` attestation was issued by X before `T_r` under a delegation from root P; the SRL of X has `next-update` 1799999000 and the SRL of P is fresh; store: R | `9/srl_stale` (fail-closed class) |
| RT29 | ATEP-R e-stop from Y; Y's `fleet-member` and `safety-certified` attestations were issued by X before `T_r` under a delegation from root P; same SRLs; store: R | accept with the warning `SRL of <X> is past next-update 1799999000; using the stale copy` |
| SU21 | policy `{roots: [I], rules: [], atep_r: true, follow_succession: true}` (no fixture rule: a `fleet-member` attestation cannot satisfy the rule `operator`, so the class requirement is the only thing evaluated, decision 46); E is class `telemetry`; `A_O` is a `fleet-member` attestation of O from I; `SUC` | accept, `command_class` `telemetry`, one claim `fleet-member`, chain `A_O`, `SUC` |
| SU22 | as SU21 with `follow_succession` absent | `9/claim_missing` |

### Known gaps

| Row | Behavior | Section | Status |
| --- | --- | --- | --- |
| 8 | ATEP-R: missing SRL fails closed for motion, actuation, maintenance and non e-stop safety; combinations of step 1 failures; e-stop expiry relaxation limits | 17 | Closed in Draft 09 for the four classes with no list cached (four vectors). Open: combinations of step 1 failures and the limits of the e-stop relaxation |

### Decisions

These are the decisions of the core section 20 that concern ATEP-R, with their numbers.

10. **ATEP-R step 1 position.** After all core step 1 checks, on the inner message for tag 96, in the order unencrypted, missing class, unknown class.
11. **ATEP-R and the configured SRL mode.** The class mode replaces `on_stale` and `on_missing` for every issuer in the class requirement only; the policy rules keep the configured mode. A class that fails closed also fails closed on a missing list.
37. **An e-stop from a retired identity is rejected at step 8**, like one from a compromised identity: the e-stop exception covers claim expiry only (issue 28 of Draft 03, ATEP-R profile). The robot keeps its last safe behavior, and the fleet operator replaces the unit's authority through its successor.
46. **SU21 and SU22 are evaluated without the fixture rule** (Rust finding 43): `rules` is empty and the ATEP-R class requirement is the only thing evaluated, because a `fleet-member` attestation cannot satisfy the rule `operator`.

83 (the example). **Among alternatives, a stale or missing revocation list is reported first** (Rust finding 57, Draft 08). The core text states the rule. Here the example: a requirement with alternatives (the ATEP-R classes `motion` and the e-stop of `safety`) that fails in every alternative reports the alternative that satisfied the most rules, ties to the first; Draft 07 stopped there. When the sender holds the claims of a later alternative and the only thing wrong is a stale or missing list under a fail-closed setting, the first alternative (`fleet-controller`, which the sender does not hold) satisfied as many rules as the later one (none) and was reported, so the rejection said `claim_missing` and sent the operator to look for a certification the sender never needed. The vector is `motion-member-peer-motion-stale-srl` (a `motion` command from a member with a `peer-motion` naming the receiver, the root's list past `next-update`, expected step 9 `srl_stale`). Draft 10 adds three vectors to this example: `motion` with `fleet-controller` expired and the sender holding only `fleet-member` (`claim_missing`, because the second alternative satisfied one rule and the first none); a tie at none, with the first alternative absent and the second holding an expired `fleet-member` and a good `peer-motion` (`claim_missing`, the first alternative wins the tie because counting stops at the expired rule); and `fleet-controller` expired with a `peer-motion` that names another agent (`claim_data_mismatch`).
