//! Library level tests of ATEP-R on top of the core, independent of the vector files.

use atep_core::attestation::{authority_data, claims, AttestationParams};
use atep_core::cbor::Value;
use atep_core::consts::*;
use atep_core::envelope::{sign, with_unprotected, SignMode, SignParams};
use atep_core::keys::{AgentId, Identity, Seeds};
use atep_core::srl::SrlPolicy;
use atep_core::{encrypt, verify, EncryptRandomness, ErrorCode, Policy, Rule, TrustPolicy};
use atep_profile_r::{claims as rc, enforce, Outcome, HDR_COMMAND_CLASS, PROFILE};

const NOW: i64 = 1_800_000_000;
const DAY: i64 = 86_400;

fn ident(n: u8, enc: bool) -> Identity {
    Identity::from_seeds(Seeds {
        ed25519: [n; 32],
        mldsa65: [n + 1; 32],
        x25519: enc.then_some([n + 2; 32]),
        mlkem768: enc.then_some([n + 3; 64]),
    })
    .unwrap()
}

fn std_att(issuer: &Identity, subject: AgentId, claim: &str, data: Value, id: u8) -> Vec<u8> {
    let mut p = AttestationParams::new(subject, claim, NOW - 10 * DAY, NOW + 60 * DAY).unwrap();
    p.data = data;
    p.id = [id; 16];
    p.nonce = [id; 16];
    p.mode = SignMode::Deterministic;
    p.allow_long_default = true;
    atep_core::attestation::issue(issuer, &p).unwrap()
}

/// Encrypted envelope from `sender` to `to` with inline attestations and, when given, the ATEP-R command class.
fn envelope(
    sender: &Identity,
    to: &Identity,
    class: Option<&str>,
    payload: &[u8],
    inline: &[Vec<u8>],
) -> Vec<u8> {
    let mut sp = SignParams::new(payload, CT_DATA, [5; 16], NOW - 10);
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

fn claims_data(list: &[&str]) -> Value {
    authority_data(list)
}

fn trust(roots: &[&Identity], rules: Vec<Rule>) -> TrustPolicy {
    TrustPolicy {
        roots: roots.iter().map(|r| r.agent_id()).collect(),
        rules,
        ..TrustPolicy::default()
    }
}

#[test]
fn atep_r_table_and_failsafe() {
    let (root, ctl, member, bob) = (
        ident(10, false),
        ident(20, false),
        ident(40, false),
        ident(50, true),
    );
    let auth = std_att(
        &root,
        ctl.agent_id(),
        claims::ISSUER_AUTHORITY,
        claims_data(&[rc::FLEET_MEMBER]),
        1,
    );
    let fm = std_att(
        &ctl,
        member.agent_id(),
        rc::FLEET_MEMBER,
        Value::Map(vec![]),
        2,
    );
    let mut t = trust(&[&root], vec![]);
    t.profile_switches = vec!["atep_r".to_string()];
    t.srl = SrlPolicy::STRICT;
    let pol = Policy {
        recipient: Some(&bob),
        trust: Some(t),
        profiles: vec![&PROFILE],
        ..Policy::default()
    };
    // telemetry: fleet-member is enough, and a missing SRL does not stop it
    let telemetry = envelope(
        &member,
        &bob,
        Some("telemetry"),
        b"t",
        &[fm.clone(), auth.clone()],
    );
    match enforce(&telemetry, &pol, NOW) {
        Outcome::Honor(v) => {
            assert_eq!(
                v.members,
                vec![("command_class".to_string(), "telemetry".into())]
            );
            assert_eq!(v.warnings.len(), 2);
        }
        Outcome::Ignore(r) => panic!("{r}"),
    }
    // motion from the same unit is ignored (no fleet-controller, no peer-motion)
    let motion = envelope(
        &member,
        &bob,
        Some("motion"),
        b"m",
        &[fm.clone(), auth.clone()],
    );
    assert!(matches!(enforce(&motion, &pol, NOW), Outcome::Ignore(_)));
    // no command class, unknown class, no encryption
    let nocls = envelope(&member, &bob, None, b"m", &[]);
    assert_eq!(
        verify(&nocls, &pol, NOW).unwrap_err().code,
        ErrorCode::Profile("missing_command_class")
    );
    let bad = envelope(&member, &bob, Some("fly"), b"m", &[]);
    assert_eq!(
        verify(&bad, &pol, NOW).unwrap_err().code,
        ErrorCode::Profile("unknown_command_class")
    );
    // an ordinary (non ATEP-R) policy ignores the class header
    let plain = Policy {
        recipient: Some(&bob),
        ..Policy::default()
    };
    assert!(verify(&bad, &plain, NOW).unwrap().members.is_empty());
}

#[test]
fn a_switch_without_the_profile_is_reported_and_the_core_rules_apply() {
    let (member, bob) = (ident(40, false), ident(50, true));
    let env = envelope(&member, &bob, Some("fly"), b"m", &[]);
    let t = TrustPolicy {
        profile_switches: vec!["atep_r".to_string()],
        ..TrustPolicy::default()
    };
    let pol = Policy {
        recipient: Some(&bob),
        trust: Some(t),
        ..Policy::default()
    };
    let v = verify(&env, &pol, NOW).unwrap();
    assert_eq!(v.profile_not_implemented, vec!["atep_r".to_string()]);
    assert!(v.members.is_empty());
}
