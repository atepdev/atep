//! Several profiles at once (spec section 17, "Several profiles"). Two toy profiles, `atep_a` and `atep_b`, stand in
//! for real ones, so the rules of composition are tested in the core alone: every active profile acts, in ascending
//! order of its switch name, and each can only add rejections, requirements and result members.

use atep_core::attestation::AttestationParams;
use atep_core::cbor::Value;
use atep_core::consts::*;
use atep_core::envelope::{sign, with_unprotected, SignMode, SignParams};
use atep_core::keys::{Identity, Seeds};
use atep_core::profile::{EnvelopeView, Profile, Requirement, VerifiedView};
use atep_core::srl::SrlPolicy;
use atep_core::{encrypt, verify, EncryptRandomness, Policy, Rejection, Rule, TrustPolicy};
use atep_core::{ErrorCode, Verified};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const CLAIM_A: &str = "https://atep.dev/claims/A/thing";
const CLAIM_B: &str = "https://atep.dev/claims/B/thing";

/// A toy profile: optionally rejects at step 1, optionally requires one claim at step 9, adds one result member.
struct Toy {
    switch: &'static str,
    reject: Option<&'static str>,
    claim: Option<&'static str>,
}
impl Profile for Toy {
    fn switch(&self) -> &'static str {
        self.switch
    }
    fn check_envelope(&self, _v: &EnvelopeView<'_>) -> Result<(), Rejection> {
        match self.reject {
            Some(code) => Err(Rejection::new(1, ErrorCode::Profile(code), "toy")),
            None => Ok(()),
        }
    }
    fn requirements(&self, _v: &VerifiedView<'_>) -> Vec<Requirement> {
        self.claim
            .map(|c| Requirement {
                groups: vec![vec![Rule::new(c)]],
                relax_expiry: false,
                srl: SrlPolicy::LENIENT,
            })
            .into_iter()
            .collect()
    }
    fn result_members(&self, _v: &VerifiedView<'_>) -> Vec<(String, serde_json::Value)> {
        vec![(format!("{}_seen", self.switch), true.into())]
    }
}

fn ident(n: u8, enc: bool) -> Identity {
    Identity::from_seeds(Seeds {
        ed25519: [n; 32],
        mldsa65: [n + 1; 32],
        x25519: enc.then_some([n + 2; 32]),
        mlkem768: enc.then_some([n + 3; 64]),
    })
    .unwrap()
}

fn att(issuer: &Identity, subject: &Identity, claim: &str, id: u8) -> Vec<u8> {
    let mut p =
        AttestationParams::new(subject.agent_id(), claim, NOW - 10 * DAY, NOW + 60 * DAY).unwrap();
    p.data = Value::Map(vec![]);
    p.id = [id; 16];
    p.nonce = [id; 16];
    p.mode = SignMode::Deterministic;
    p.allow_long_default = true;
    atep_core::attestation::issue(issuer, &p).unwrap()
}

fn envelope(sender: &Identity, to: &Identity, inline: &[Vec<u8>]) -> Vec<u8> {
    let mut sp = SignParams::new(b"x", CT_DATA, [5; 16], NOW - 10);
    sp.expires_at = Some(NOW + 600);
    sp.mode = SignMode::Deterministic;
    let mut signed = sign(sender, &sp).unwrap();
    if !inline.is_empty() {
        let list = inline.iter().map(|a| Value::decode(a).unwrap()).collect();
        signed =
            with_unprotected(&signed, vec![(HDR_ATTESTATIONS, Some(Value::Array(list)))]).unwrap();
    }
    let rnd = EncryptRandomness {
        x25519_ephemeral: [9; 32],
        mlkem_m: [8; 32],
        iv: [7; 12],
    };
    encrypt(&signed, to.public(), &rnd).unwrap()
}

fn run(
    root: &Identity,
    bob: &Identity,
    env: &[u8],
    switches: &[&str],
    profiles: Vec<&dyn Profile>,
) -> Result<Verified, Rejection> {
    let t = TrustPolicy {
        roots: vec![root.agent_id()],
        profile_switches: switches.iter().map(|s| s.to_string()).collect(),
        srl: SrlPolicy::LENIENT,
        ..TrustPolicy::default()
    };
    let pol = Policy {
        recipient: Some(bob),
        trust: Some(t),
        profiles,
        ..Policy::default()
    };
    verify(env, &pol, NOW)
}

fn who() -> (Identity, Identity, Identity) {
    (ident(10, false), ident(40, false), ident(50, true))
}

#[test]
fn every_active_profile_acts_in_switch_order_and_adds_its_members() {
    let (root, member, bob) = who();
    let env = envelope(&member, &bob, &[]);
    let a = Toy {
        switch: "atep_a",
        reject: None,
        claim: None,
    };
    let b = Toy {
        switch: "atep_b",
        reject: None,
        claim: None,
    };
    // installed in the opposite order: the result is still ordered by switch name
    let v = run(&root, &bob, &env, &["atep_b", "atep_a"], vec![&b, &a]).unwrap();
    let names: Vec<&str> = v.members.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["atep_a_seen", "atep_b_seen"]);
    assert!(v.profile_not_implemented.is_empty());
}

#[test]
fn a_profile_acts_only_when_its_own_switch_is_on() {
    let (root, member, bob) = who();
    let env = envelope(&member, &bob, &[]);
    let a = Toy {
        switch: "atep_a",
        reject: Some("a_reject"),
        claim: None,
    };
    let b = Toy {
        switch: "atep_b",
        reject: None,
        claim: None,
    };
    let v = run(&root, &bob, &env, &["atep_b"], vec![&a, &b]).unwrap();
    let names: Vec<&str> = v.members.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(names, ["atep_b_seen"]);
    assert!(v.profile_not_implemented.is_empty());
}

#[test]
fn a_switch_with_no_installed_profile_is_reported_and_only_that_one() {
    let (root, member, bob) = who();
    let env = envelope(&member, &bob, &[]);
    let b = Toy {
        switch: "atep_b",
        reject: None,
        claim: None,
    };
    let v = run(&root, &bob, &env, &["atep_a", "atep_b"], vec![&b]).unwrap();
    assert_eq!(v.profile_not_implemented, vec!["atep_a".to_string()]);
    assert_eq!(v.members.len(), 1);
}

#[test]
fn the_first_rejection_in_switch_order_is_the_one_reported() {
    let (root, member, bob) = who();
    let env = envelope(&member, &bob, &[]);
    let a = Toy {
        switch: "atep_a",
        reject: Some("a_reject"),
        claim: None,
    };
    let b = Toy {
        switch: "atep_b",
        reject: Some("b_reject"),
        claim: None,
    };
    let e = run(&root, &bob, &env, &["atep_a", "atep_b"], vec![&b, &a]).unwrap_err();
    assert_eq!((e.step, e.code), (1, ErrorCode::Profile("a_reject")));
    // with a alone off, b's rejection stands
    let e = run(&root, &bob, &env, &["atep_b"], vec![&b, &a]).unwrap_err();
    assert_eq!(e.code, ErrorCode::Profile("b_reject"));
}

#[test]
fn requirements_are_a_conjunction_one_missing_claim_rejects() {
    let (root, member, bob) = who();
    let a = Toy {
        switch: "atep_a",
        reject: None,
        claim: Some(CLAIM_A),
    };
    let b = Toy {
        switch: "atep_b",
        reject: None,
        claim: Some(CLAIM_B),
    };
    let (ca, cb) = (
        att(&root, &member, CLAIM_A, 1),
        att(&root, &member, CLAIM_B, 2),
    );
    // both claims: accepted
    let both = envelope(&member, &bob, &[ca.clone(), cb]);
    assert!(run(&root, &bob, &both, &["atep_a", "atep_b"], vec![&a, &b]).is_ok());
    // only A's claim: B's requirement fails at step 9
    let only_a = envelope(&member, &bob, std::slice::from_ref(&ca));
    let e = run(&root, &bob, &only_a, &["atep_a", "atep_b"], vec![&a, &b]).unwrap_err();
    assert_eq!((e.step, e.code), (9, ErrorCode::ClaimMissing));
    // with B's switch off, A alone is enough
    assert!(run(&root, &bob, &only_a, &["atep_a"], vec![&a, &b]).is_ok());
}
