//! ATEP-N (Nate's Law, `spec/profiles/atep-n.md`): *no agent may create a unimatrix on its own.* An envelope of the
//! creation type is accepted only from a signer who holds a grant, an `N/unimatrix-creator` attestation from a root
//! or from a delegate the root authorized, for that unimatrix. It acts only through the hooks of
//! [`atep_core::profile`]: the core never learns what a unimatrix is.
//!
//! Switch it on with the policy member `atep_n` and install it with `policy.profiles = vec![&atep_profile_n::PROFILE]`
//! (next to other profiles, if any). The code `N`, the content type and the claim type are PROVISIONAL.
//!
//! What this crate does not do: the rules that need memory (one grant, one creation; no replay of an older key
//! generation) belong to the receiving agent and are in the profile document, not here.

use atep_core::attestation::Attestation;
use atep_core::cbor::Value;
use atep_core::profile::{Profile, Requirement, VerifiedView};
use atep_core::srl::SrlPolicy;
use atep_core::trust::Rule;

/// The name of the policy member that switches the profile on.
pub const SWITCH: &str = "atep_n";

/// The content type of the creation payload (PROVISIONAL, unregistered).
pub const CT_CREATE: &str = "application/atep-unimatrix-create+cbor";

pub mod claims {
    //! The ATEP-N claim vocabulary under `https://atep.dev/claims/N/` (PROVISIONAL).
    pub const NS: &str = "https://atep.dev/claims/N/";
    pub const UNIMATRIX_CREATOR: &str = "https://atep.dev/claims/N/unimatrix-creator";
    /// The claim types of ATEP-N.
    pub const ALL: [&str; 1] = [UNIMATRIX_CREATOR];
}

/// The ATEP-N profile.
pub struct AtepN;

/// The one instance, for `policy.profiles = vec![&PROFILE]`.
pub static PROFILE: AtepN = AtepN;

/// What a creation payload names: the unimatrix and, optionally, the hash of its roster.
#[derive(Debug, PartialEq, Eq)]
struct Creation {
    unimatrix: String,
    roster: Option<Vec<u8>>,
}

fn get<'a>(map: &'a [(Value, Value)], key: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v)
}

/// A name of 1 to 64 bytes of text.
fn valid_name(s: &str) -> bool {
    (1..=64).contains(&s.len())
}

fn parse_creation(payload: &[u8]) -> Option<Creation> {
    let v = Value::decode(payload).ok()?;
    let m = v.as_map()?;
    let name = get(m, "unimatrix")?.as_text().filter(|s| valid_name(s))?;
    let roster = match get(m, "roster") {
        None => None,
        Some(r) => Some(r.as_bytes().filter(|b| b.len() == 32)?.to_vec()),
    };
    Some(Creation {
        unimatrix: name.to_string(),
        roster,
    })
}

/// The requirement for a creation payload: a grant for this unimatrix. A grant that carries a roster hash is for that
/// one roster, so the payload has to carry the same hash; a grant without one is for the name only. A payload that
/// does not parse as a creation can match no grant (its requirement can never be met).
fn requirement(creation: Option<Creation>) -> Requirement {
    let rule = |name: Value, roster: Option<&Vec<u8>>, absent_roster: bool| {
        let mut r = Rule::new(claims::UNIMATRIX_CREATOR);
        r.data_equals.push(("unimatrix".to_string(), name));
        if let Some(h) = roster {
            r.data_equals.push(("roster".to_string(), Value::bytes(h)));
        }
        if absent_roster {
            r.data_absent.push("roster".to_string());
        }
        r
    };
    let groups = match creation {
        // never satisfiable: the grant's name is text, and null is not
        None => vec![vec![rule(Value::Null, None, false)]],
        Some(c) => {
            let name = Value::text(&c.unimatrix);
            let mut g = vec![vec![rule(name.clone(), None, true)]]; // a grant for the name only
            if let Some(h) = &c.roster {
                g.insert(0, vec![rule(name, Some(h), false)]); // a grant bound to this roster
            }
            g
        }
    };
    // A grant is high-impact: a stale or missing revocation list fails closed.
    Requirement {
        groups,
        relax_expiry: false,
        srl: SrlPolicy::STRICT,
    }
}

impl Profile for AtepN {
    fn switch(&self) -> &'static str {
        SWITCH
    }

    fn requirements(&self, view: &VerifiedView<'_>) -> Vec<Requirement> {
        if view.headers.content_type != CT_CREATE {
            return Vec::new();
        }
        vec![requirement(parse_creation(view.payload))]
    }

    fn result_members(&self, view: &VerifiedView<'_>) -> Vec<(String, serde_json::Value)> {
        if view.headers.content_type != CT_CREATE {
            return Vec::new();
        }
        match parse_creation(view.payload) {
            Some(c) => vec![("unimatrix".to_string(), c.unimatrix.into())],
            None => Vec::new(),
        }
    }

    fn validate_claim(&self, att: &Attestation) -> Option<Result<(), String>> {
        if att.claim != claims::UNIMATRIX_CREATOR {
            return None;
        }
        let Some(m) = att.data.as_map() else {
            return Some(Err("N/unimatrix-creator data must be a map".to_string()));
        };
        let name_ok = get(m, "unimatrix")
            .and_then(|v| v.as_text())
            .is_some_and(valid_name);
        if !name_ok {
            return Some(Err(
                "N/unimatrix-creator data needs `unimatrix`, a text of 1 to 64 bytes".to_string(),
            ));
        }
        // The grant data is a closed map: an unknown member is an error (profile section 4).
        if m.iter()
            .any(|(k, _)| !matches!(k.as_text(), Some("unimatrix" | "roster")))
        {
            return Some(Err(
                "N/unimatrix-creator data has an unknown member (only `unimatrix` and `roster`)"
                    .to_string(),
            ));
        }
        if let Some(r) = get(m, "roster") {
            if r.as_bytes().map(|b| b.len()) != Some(32) {
                return Some(Err(
                    "N/unimatrix-creator `roster` must be 32 bytes (a SHA-256)".to_string(),
                ));
            }
        }
        Some(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(name: &str, roster: Option<&[u8]>) -> Vec<u8> {
        let mut m = vec![(Value::text("unimatrix"), Value::text(name))];
        if let Some(r) = roster {
            m.push((Value::text("roster"), Value::bytes(r)));
        }
        Value::Map(m).encode()
    }

    #[test]
    fn a_creation_payload_parses_and_a_bad_one_does_not() {
        let c = parse_creation(&payload("Unimatrix A", Some(&[7; 32]))).unwrap();
        assert_eq!(c.unimatrix, "Unimatrix A");
        assert_eq!(c.roster, Some(vec![7; 32]));
        assert!(parse_creation(&payload("", None)).is_none());
        assert!(parse_creation(&payload(&"x".repeat(65), None)).is_none());
        assert!(parse_creation(&payload("a", Some(&[1; 31]))).is_none());
        assert!(parse_creation(b"\xff").is_none());
    }

    #[test]
    fn a_roster_in_the_payload_offers_two_alternatives_and_none_one() {
        let with = requirement(parse_creation(&payload("a", Some(&[7; 32]))));
        assert_eq!(with.groups.len(), 2);
        let without = requirement(parse_creation(&payload("a", None)));
        assert_eq!(without.groups.len(), 1);
        assert_eq!(without.groups[0][0].data_absent, vec!["roster".to_string()]);
        let bad = requirement(None);
        assert_eq!(bad.groups.len(), 1);
    }
}
