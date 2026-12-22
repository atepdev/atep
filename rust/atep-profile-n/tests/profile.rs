//! Library level tests of ATEP-N on top of the core, independent of the vector files.

use atep_core::attestation::{authority_data, claims, AttestationParams};
use atep_core::cbor::Value;
use atep_core::envelope::{sign, with_unprotected, SignMode, SignParams};
use atep_core::keys::{AgentId, Identity, Seeds};
use atep_core::srl::{ingest, MemorySrlCache, RevocationEntry, RevokedId, Srl, SrlPolicy};
use atep_core::{encrypt, verify, EncryptRandomness, ErrorCode, Policy, Rejection, TrustPolicy};
use atep_profile_n::{claims as nc, CT_CREATE, PROFILE};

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

fn srl(issuer: &Identity, revoked: Vec<RevocationEntry>) -> Vec<u8> {
    atep_core::srl::create(
        issuer,
        &Srl {
            issuer: issuer.agent_id(),
            sequence: 1,
            issued_at: NOW - 100,
            next_update: NOW + 1000,
            revoked,
        },
        [1; 16],
        SignMode::Deterministic,
        true,
    )
    .unwrap()
}

fn text_map(v: Vec<(&str, Value)>) -> Value {
    Value::Map(v.into_iter().map(|(k, v)| (Value::text(k), v)).collect())
}

fn grant_data(name: &str, roster: Option<&[u8]>) -> Value {
    let mut v = vec![("unimatrix", Value::text(name))];
    if let Some(r) = roster {
        v.push(("roster", Value::bytes(r)));
    }
    text_map(v)
}

fn creation(name: &str, roster: Option<&[u8]>) -> Vec<u8> {
    let mut v = vec![("unimatrix", Value::text(name))];
    if let Some(r) = roster {
        v.push(("roster", Value::bytes(r)));
    }
    v.push(("body", Value::bytes(b"keys, profile, members")));
    text_map(v).encode()
}

/// An encrypted creation envelope from `sender` to `to` carrying these attestations.
fn envelope(sender: &Identity, to: &Identity, payload: &[u8], inline: &[Vec<u8>]) -> Vec<u8> {
    let mut sp = SignParams::new(payload, CT_CREATE, [5; 16], NOW - 10);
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

struct World {
    root: Identity,
    delegate: Identity,
    creator: Identity,
    bob: Identity,
    cache: MemorySrlCache,
}

fn world() -> World {
    let (root, delegate, creator, bob) = (
        ident(10, false),
        ident(20, false),
        ident(40, false),
        ident(50, true),
    );
    let mut cache = MemorySrlCache::new();
    for i in [&root, &delegate] {
        ingest(&mut cache, &srl(i, vec![]), &[], NOW).unwrap();
    }
    World {
        root,
        delegate,
        creator,
        bob,
        cache,
    }
}

fn run(
    w: &World,
    env: &[u8],
    cache: Option<&MemorySrlCache>,
) -> Result<atep_core::Verified, Rejection> {
    let t = TrustPolicy {
        roots: vec![w.root.agent_id()],
        profile_switches: vec!["atep_n".to_string()],
        srl: SrlPolicy::LENIENT,
        ..TrustPolicy::default()
    };
    let pol = Policy {
        recipient: Some(&w.bob),
        trust: Some(t),
        profiles: vec![&PROFILE],
        srls: cache.map(|c| c as &dyn atep_core::srl::SrlCache),
        ..Policy::default()
    };
    verify(env, &pol, NOW)
}

fn code(r: Result<atep_core::Verified, Rejection>) -> (u8, ErrorCode) {
    let e = r.unwrap_err();
    (e.step, e.code)
}

#[test]
fn a_grant_from_a_root_for_this_unimatrix_is_accepted() {
    let w = world();
    let g = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("Unimatrix A", None),
        1,
    );
    let env = envelope(&w.creator, &w.bob, &creation("Unimatrix A", None), &[g]);
    let v = run(&w, &env, Some(&w.cache)).unwrap();
    assert_eq!(
        v.members,
        vec![("unimatrix".to_string(), "Unimatrix A".into())]
    );
    assert_eq!(v.claims.len(), 1);
    assert_eq!(v.claims[0].claim, nc::UNIMATRIX_CREATOR);
}

#[test]
fn a_grant_through_a_delegate_is_accepted_and_without_the_delegation_it_is_not() {
    let w = world();
    let auth = att(
        &w.root,
        w.delegate.agent_id(),
        claims::ISSUER_AUTHORITY,
        authority_data(&[nc::UNIMATRIX_CREATOR, claims::ISSUER_AUTHORITY]),
        1,
    );
    let g = att(
        &w.delegate,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("Unimatrix A", None),
        2,
    );
    let env = envelope(
        &w.creator,
        &w.bob,
        &creation("Unimatrix A", None),
        &[g.clone(), auth],
    );
    assert!(run(&w, &env, Some(&w.cache)).is_ok());
    // the delegate was never authorized by a root
    let env = envelope(&w.creator, &w.bob, &creation("Unimatrix A", None), &[g]);
    let (step, c) = code(run(&w, &env, Some(&w.cache)));
    assert_eq!(step, 9);
    assert!(
        matches!(c, ErrorCode::ChainBroken | ErrorCode::IssuerNotAuthorized),
        "{c:?}"
    );
}

#[test]
fn no_grant_a_grant_for_another_name_and_a_malformed_payload_are_rejected() {
    let w = world();
    let none = envelope(&w.creator, &w.bob, &creation("Unimatrix A", None), &[]);
    assert_eq!(
        code(run(&w, &none, Some(&w.cache))),
        (9, ErrorCode::ClaimMissing)
    );
    let g = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("Unimatrix B", None),
        1,
    );
    let other = envelope(
        &w.creator,
        &w.bob,
        &creation("Unimatrix A", None),
        std::slice::from_ref(&g),
    );
    assert_eq!(
        code(run(&w, &other, Some(&w.cache))),
        (9, ErrorCode::ClaimDataMismatch)
    );
    let junk = envelope(&w.creator, &w.bob, b"\xff\xff", &[g]);
    assert_eq!(
        code(run(&w, &junk, Some(&w.cache))),
        (9, ErrorCode::ClaimDataMismatch)
    );
}

#[test]
fn a_roster_bound_grant_needs_the_same_roster_and_a_plain_grant_does_not() {
    let w = world();
    let (r1, r2) = ([1u8; 32], [2u8; 32]);
    let bound = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("A", Some(&r1)),
        1,
    );
    let plain = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("A", None),
        2,
    );
    let ok = |payload: Vec<u8>, g: &Vec<u8>| {
        run(
            &w,
            &envelope(&w.creator, &w.bob, &payload, std::slice::from_ref(g)),
            Some(&w.cache),
        )
    };
    assert!(ok(creation("A", Some(&r1)), &bound).is_ok());
    assert_eq!(
        code(ok(creation("A", Some(&r2)), &bound)),
        (9, ErrorCode::ClaimDataMismatch)
    );
    // the payload names no roster, but the grant is bound to one
    assert_eq!(
        code(ok(creation("A", None), &bound)),
        (9, ErrorCode::ClaimDataMismatch)
    );
    // a grant for the name only may be used with any roster, or none
    assert!(ok(creation("A", Some(&r2)), &plain).is_ok());
    assert!(ok(creation("A", None), &plain).is_ok());
}

#[test]
fn a_revoked_or_expired_grant_and_a_stale_or_missing_list_fail() {
    let w = world();
    let g = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        grant_data("A", None),
        7,
    );
    let env = envelope(
        &w.creator,
        &w.bob,
        &creation("A", None),
        std::slice::from_ref(&g),
    );
    // revoked on the root's list
    let mut cache = MemorySrlCache::new();
    let revoked = srl(
        &w.root,
        vec![RevocationEntry {
            id: RevokedId::Attestation([7; 16]),
            reason: "withdrawn".into(),
            revoked_at: NOW - 50,
        }],
    );
    ingest(&mut cache, &revoked, &[], NOW).unwrap();
    assert_eq!(
        code(run(&w, &env, Some(&cache))),
        (9, ErrorCode::AttestationRevoked)
    );
    // no list at all fails closed, although the policy itself is lenient
    assert_eq!(code(run(&w, &env, None)), (9, ErrorCode::SrlUnavailable));
    // a list past its next-update fails closed
    let mut stale = MemorySrlCache::new();
    let old = atep_core::srl::create(
        &w.root,
        &Srl {
            issuer: w.root.agent_id(),
            sequence: 1,
            issued_at: NOW - 3 * DAY,
            next_update: NOW - 2 * DAY,
            revoked: vec![],
        },
        [1; 16],
        SignMode::Deterministic,
        true,
    )
    .unwrap();
    ingest(&mut stale, &old, &[], NOW - 3 * DAY + 10).unwrap();
    assert_eq!(code(run(&w, &env, Some(&stale))), (9, ErrorCode::SrlStale));
}

#[test]
fn only_the_creation_type_is_checked_and_a_bad_grant_is_a_schema_error() {
    let w = world();
    // an envelope of another content type is not ATEP-N's business
    let mut sp = SignParams::new(b"hello", atep_core::consts::CT_DATA, [5; 16], NOW - 10);
    sp.expires_at = Some(NOW + 600);
    sp.mode = SignMode::Deterministic;
    let signed = sign(&w.creator, &sp).unwrap();
    let rnd = EncryptRandomness {
        x25519_ephemeral: [9; 32],
        mlkem_m: [8; 32],
        iv: [7; 12],
    };
    let other = encrypt(&signed, w.bob.public(), &rnd).unwrap();
    let v = run(&w, &other, Some(&w.cache)).unwrap();
    assert!(v.members.is_empty() && v.claims.is_empty());
    // a grant whose data is not a name is attestation_schema_invalid when it is relied on
    let bad = att(
        &w.root,
        w.creator.agent_id(),
        nc::UNIMATRIX_CREATOR,
        text_map(vec![("unimatrix", Value::Int(1))]),
        3,
    );
    let env = envelope(&w.creator, &w.bob, &creation("A", None), &[bad]);
    let (step, c) = code(run(&w, &env, Some(&w.cache)));
    assert_eq!(step, 9);
    assert_eq!(c, ErrorCode::AttestationSchemaInvalid);
}
