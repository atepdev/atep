//! ATEP-N and ATEP-R on the same channel (spec section 17, "Several profiles"). A creation envelope sent where
//! `atep_r` is on needs a command class as well as a grant, and the two profiles act together.

use atep_core::attestation::AttestationParams;
use atep_core::cbor::Value;
use atep_core::envelope::{sign, with_unprotected, SignMode, SignParams};
use atep_core::keys::{AgentId, Identity, Seeds};
use atep_core::srl::{ingest, MemorySrlCache, Srl, SrlPolicy};
use atep_core::{encrypt, verify, EncryptRandomness, ErrorCode, Policy, Rejection, TrustPolicy};
use atep_profile_n::{claims as nc, CT_CREATE, PROFILE as N};
use atep_profile_r::{claims as rc, HDR_COMMAND_CLASS, PROFILE as R};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;
const HDR_ATTESTATIONS: i64 = -70009;

fn ident(n: u8, enc: bool) -> Identity {
    Identity::from_seeds(Seeds {
        ed25519: [n; 32],
        mldsa65: [n + 1; 32],
        x25519: enc.then_some([n + 2; 32]),
        mlkem768: enc.then_some([n + 3; 64]),
    })
    .unwrap()
}

fn att(issuer: &Identity, subject: AgentId, claim: &str, data: Value, id: u8) -> Vec<u8> {
    let mut p = AttestationParams::new(subject, claim, NOW - 10 * DAY, NOW + 60 * DAY).unwrap();
    p.data = data;
    p.id = [id; 16];
    p.nonce = [id; 16];
    p.mode = SignMode::Deterministic;
    p.allow_long_default = true;
    atep_core::attestation::issue(issuer, &p).unwrap()
}

fn srl(issuer: &Identity) -> Vec<u8> {
    atep_core::srl::create(
        issuer,
        &Srl {
            issuer: issuer.agent_id(),
            sequence: 1,
            issued_at: NOW - 100,
            next_update: NOW + 1000,
            revoked: vec![],
        },
        [1; 16],
        SignMode::Deterministic,
        true,
    )
    .unwrap()
}

fn map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (Value::text(k), v)).collect())
}

fn envelope(sender: &Identity, to: &Identity, class: Option<&str>, inline: &[Vec<u8>]) -> Vec<u8> {
    let payload = map(vec![("unimatrix", Value::text("Unimatrix A"))]).encode();
    let mut sp = SignParams::new(&payload, CT_CREATE, [5; 16], NOW - 10);
    sp.expires_at = Some(NOW + 600);
    sp.mode = SignMode::Deterministic;
    if let Some(c) = class {
        sp.extra_protected = vec![(HDR_COMMAND_CLASS, Value::text(c))];
    }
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

struct World {
    root: Identity,
    creator: Identity,
    bob: Identity,
    cache: MemorySrlCache,
    grant: Vec<u8>,
    member: Vec<u8>,
}

fn world() -> World {
    let (root, creator, bob) = (ident(10, false), ident(40, false), ident(50, true));
    let mut cache = MemorySrlCache::new();
    ingest(&mut cache, &srl(&root), &[], NOW).unwrap();
    let grant = att(
        &root,
        creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        map(vec![("unimatrix", Value::text("Unimatrix A"))]),
        1,
    );
    // the root issues fleet-member itself, so the chain is one link
    let member = att(
        &root,
        creator.agent_id(),
        rc::FLEET_MEMBER,
        map(vec![("fleet", Value::text("fleet-7"))]),
        2,
    );
    World {
        root,
        creator,
        bob,
        cache,
        grant,
        member,
    }
}

fn run(
    w: &World,
    env: &[u8],
    switches: &[&str],
    install_n_first: bool,
) -> Result<atep_core::Verified, Rejection> {
    let t = TrustPolicy {
        roots: vec![w.root.agent_id()],
        profile_switches: switches.iter().map(|s| s.to_string()).collect(),
        srl: SrlPolicy::LENIENT,
        ..TrustPolicy::default()
    };
    let profiles: Vec<&dyn atep_core::profile::Profile> = if install_n_first {
        vec![&N, &R]
    } else {
        vec![&R, &N]
    };
    let pol = Policy {
        recipient: Some(&w.bob),
        trust: Some(t),
        profiles,
        srls: Some(&w.cache),
        ..Policy::default()
    };
    verify(env, &pol, NOW)
}

#[test]
fn both_active_both_satisfied_members_come_in_switch_order() {
    let w = world();
    let env = envelope(
        &w.creator,
        &w.bob,
        Some("coordination"),
        &[w.grant.clone(), w.member.clone()],
    );
    for n_first in [false, true] {
        let v = run(&w, &env, &["atep_r", "atep_n"], n_first).unwrap();
        let names: Vec<&str> = v.members.iter().map(|(k, _)| k.as_str()).collect();
        // atep_n sorts before atep_r, whatever the order of installation or of the switches
        assert_eq!(names, ["unimatrix", "command_class"]);
        assert!(v.profile_not_implemented.is_empty());
    }
}

#[test]
fn on_an_atep_r_channel_a_creation_envelope_needs_a_command_class() {
    let w = world();
    let env = envelope(
        &w.creator,
        &w.bob,
        None,
        &[w.grant.clone(), w.member.clone()],
    );
    let e = run(&w, &env, &["atep_r", "atep_n"], false).unwrap_err();
    assert_eq!(e.step, 1);
    assert_eq!(e.code, ErrorCode::Profile("missing_command_class"));
    // with ATEP-R off, the same envelope is a valid creation
    assert!(run(&w, &env, &["atep_n"], false).is_ok());
}

#[test]
fn one_profile_satisfied_is_not_enough() {
    let w = world();
    // ATEP-R satisfied (fleet-member), no grant: ATEP-N's requirement fails
    let no_grant = envelope(
        &w.creator,
        &w.bob,
        Some("coordination"),
        std::slice::from_ref(&w.member),
    );
    let e = run(&w, &no_grant, &["atep_r", "atep_n"], false).unwrap_err();
    assert_eq!((e.step, e.code), (9, ErrorCode::ClaimMissing));
    assert!(e.detail.contains("unimatrix-creator"), "{}", e.detail);
    // the grant, but no fleet-member: ATEP-R's requirement fails
    let no_member = envelope(
        &w.creator,
        &w.bob,
        Some("coordination"),
        std::slice::from_ref(&w.grant),
    );
    let e = run(&w, &no_member, &["atep_r", "atep_n"], false).unwrap_err();
    assert_eq!((e.step, e.code), (9, ErrorCode::ClaimMissing));
    assert!(e.detail.contains("fleet-member"), "{}", e.detail);
    // with only ATEP-N on, the grant is enough
    assert!(run(&w, &no_member, &["atep_n"], false).is_ok());
}

#[test]
fn the_first_failure_in_switch_order_is_the_one_reported() {
    let w = world();
    // neither a grant nor a fleet-member: atep_n comes first
    let none = envelope(&w.creator, &w.bob, Some("coordination"), &[]);
    let e = run(&w, &none, &["atep_r", "atep_n"], false).unwrap_err();
    assert!(e.detail.contains("unimatrix-creator"), "{}", e.detail);
}
