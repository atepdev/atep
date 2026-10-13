# atep-profile-r

ATEP-R, the robotics profile of ATEP, on top of `atep-core`. **Experimental alpha**: working documents of the
unpublished Draft 10 of the specification (`spec/profiles/atep-r.md`), not independently audited.

The core answers who sent an envelope, whether it was altered, which attestations the sender holds and whether they are
revoked. This crate adds what ATEP-R says about a robot's commands: the seven command classes, the claims a sender
needs for each class, the e-stop rule and the fail-closed behavior for a stale or missing revocation list. It acts only
through the hooks of `atep_core::profile`.

```rust
use atep_core::{verify, Policy, TrustPolicy};

// The policy member `atep_r: true` switches the profile on; the profile is installed on the verifier.
let mut trust = TrustPolicy::default();
trust.profile_switches.push("atep_r".into());
let policy = Policy { trust: Some(trust), profile: Some(&atep_profile_r::PROFILE), ..Policy::default() };
```

The claim types of ATEP-R are under `https://atep.dev/claims/R/`. Licensed under Apache-2.0.
