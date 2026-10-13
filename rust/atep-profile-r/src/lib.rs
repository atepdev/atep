//! ATEP-R, the robotics profile (`spec/profiles/atep-r.md`): command classes, the claims a sender needs for each class,
//! the e-stop rule and the fail-closed behavior for revocation lists. It sits on top of `atep-core`
//! and acts only through the hooks of [`atep_core::profile`]: the core never learns what a command class is.
//!
//! Switch it on with the policy member `atep_r` and install it with `policy.profiles = vec![&atep_profile_r::PROFILE]`
//! (or call [`enforce`]).

use atep_core::attestation::Attestation;
use atep_core::cbor::Value;
use atep_core::error::{ErrorCode, Rejection};
use atep_core::keys::AgentId;
use atep_core::profile::{EnvelopeView, Profile, Requirement, VerifiedView};
use atep_core::srl::SrlPolicy;
use atep_core::trust::Rule;
use atep_core::verify::{verify, Policy, Verified};

pub mod claims {
    //! The ATEP-R claim vocabulary under `https://atep.dev/claims/R/`. `operator` is the core claim.
    pub const NS: &str = "https://atep.dev/claims/R/";
    pub const FLEET_MEMBER: &str = "https://atep.dev/claims/R/fleet-member";
    pub const FLEET_CONTROLLER: &str = "https://atep.dev/claims/R/fleet-controller";
    pub const SAFETY_CERTIFIED: &str = "https://atep.dev/claims/R/safety-certified";
    pub const SENSOR_SOURCE: &str = "https://atep.dev/claims/R/sensor-source";
    pub const SAFETY_AUTHORITY: &str = "https://atep.dev/claims/R/safety-authority";
    pub const MAINTENANCE_AUTHORITY: &str = "https://atep.dev/claims/R/maintenance-authority";
    pub const PEER_MOTION: &str = "https://atep.dev/claims/R/peer-motion";

    /// The seven ATEP-R claim types.
    pub const ALL: [&str; 7] = [
        FLEET_MEMBER,
        FLEET_CONTROLLER,
        SAFETY_CERTIFIED,
        SENSOR_SOURCE,
        SAFETY_AUTHORITY,
        MAINTENANCE_AUTHORITY,
        PEER_MOTION,
    ];
}
use claims as rc;

/// The prefix that the ATEP-R claim types had in Draft 09 and in `0.1.0-alpha.5`. The seven moved to [`claims::NS`]
/// in Draft 10; the old URIs are not claim types of any profile, so nothing would ever satisfy a rule that names one.
pub const LEGACY_CLAIM_NS: &str = "https://atep.dev/claims/robotics/";

/// A message for a claim name or URI that uses the old prefix (`robotics/fleet-member`,
/// `https://atep.dev/claims/robotics/fleet-member`), naming the new one, and `None` for anything else.
pub fn legacy_claim_hint(claim: &str) -> Option<String> {
    let rest = claim
        .strip_prefix(LEGACY_CLAIM_NS)
        .or_else(|| claim.strip_prefix("robotics/"))?;
    Some(format!(
        "`{claim}` is the Draft 09 name of an ATEP-R claim type; since Draft 10 it is `R/{rest}` ({}{rest})",
        claims::NS
    ))
}

/// The protected header label of the command class (PROVISIONAL, like the labels of the core).
pub const HDR_COMMAND_CLASS: i64 = -70014;

/// The name of the policy member that switches the profile on.
pub const SWITCH: &str = "atep_r";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandClass {
    Telemetry,
    Sensor,
    Coordination,
    Motion,
    Actuation,
    Safety,
    Maintenance,
}

impl CommandClass {
    pub const ALL: [CommandClass; 7] = [
        CommandClass::Telemetry,
        CommandClass::Sensor,
        CommandClass::Coordination,
        CommandClass::Motion,
        CommandClass::Actuation,
        CommandClass::Safety,
        CommandClass::Maintenance,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            CommandClass::Telemetry => "telemetry",
            CommandClass::Sensor => "sensor",
            CommandClass::Coordination => "coordination",
            CommandClass::Motion => "motion",
            CommandClass::Actuation => "actuation",
            CommandClass::Safety => "safety",
            CommandClass::Maintenance => "maintenance",
        }
    }

    pub fn parse(s: &str) -> Option<CommandClass> {
        CommandClass::ALL.into_iter().find(|c| c.as_str() == s)
    }

    /// Motion, actuation and maintenance fail closed on a stale or missing SRL.
    /// Telemetry, sensor and coordination may continue with a warning, as may
    /// an e-stop. Non e-stop safety commands (geofence changes) fail closed:
    /// the spec names only motion and actuation, the rest is provisional.
    fn fails_closed(self, estop: bool) -> bool {
        match self {
            CommandClass::Motion | CommandClass::Actuation | CommandClass::Maintenance => true,
            CommandClass::Safety => !estop,
            _ => false,
        }
    }
}

/// An e-stop is a `safety` payload that is a CBOR map with `command` equal to
/// `"e-stop"`. The spec does not say how an e-stop is recognized (see
/// docs/implementation-findings/rust-findings.md); anything else is treated as an ordinary safety command.
pub fn is_estop(payload: &[u8]) -> bool {
    Value::decode(payload)
        .ok()
        .and_then(|v| {
            v.as_map()?
                .iter()
                .find(|(k, _)| k.as_text() == Some("command"))
                .and_then(|(_, v)| v.as_text().map(|t| t == "e-stop"))
        })
        .unwrap_or(false)
}

/// The minimum-claims table of section 17. `local` is the receiving agent,
/// needed to evaluate `peer-motion` delegations.
pub fn requirements(class: CommandClass, estop: bool, local: Option<AgentId>) -> Requirement {
    let one = |c: &str| vec![Rule::new(c)];
    let mut relax_expiry = false;
    let groups = match class {
        CommandClass::Telemetry | CommandClass::Coordination => vec![one(rc::FLEET_MEMBER)],
        CommandClass::Sensor => vec![vec![
            Rule::new(rc::FLEET_MEMBER),
            Rule::new(rc::SENSOR_SOURCE),
        ]],
        CommandClass::Motion => {
            let mut g = vec![one(rc::FLEET_CONTROLLER)];
            if let Some(me) = local {
                let mut peer = Rule::new(rc::PEER_MOTION);
                peer.data_contains = Some(("peers".to_string(), Value::bytes(&me.0)));
                g.push(vec![Rule::new(rc::FLEET_MEMBER), peer]);
            }
            g
        }
        CommandClass::Actuation => vec![vec![
            Rule::new(rc::FLEET_CONTROLLER),
            Rule::new(rc::SAFETY_CERTIFIED),
        ]],
        CommandClass::Safety if estop => {
            // Accepted from any fleet-member with safety-certified, even if
            // other claims have expired.
            relax_expiry = true;
            vec![
                one(rc::SAFETY_AUTHORITY),
                vec![Rule::new(rc::FLEET_MEMBER), Rule::new(rc::SAFETY_CERTIFIED)],
            ]
        }
        CommandClass::Safety => vec![one(rc::SAFETY_AUTHORITY)],
        CommandClass::Maintenance => vec![one(rc::MAINTENANCE_AUTHORITY)],
    };
    Requirement {
        groups,
        relax_expiry,
        srl: if class.fails_closed(estop) {
            SrlPolicy::STRICT
        } else {
            SrlPolicy::LENIENT
        },
    }
}

/// The command class in a protected header, if the header is present: `Ok(None)` when absent, an error when it is not
/// text.
fn class_text(protected: &[u8]) -> Result<Option<String>, Rejection> {
    let v = Value::decode(protected).map_err(|e| {
        Rejection::new(
            1,
            ErrorCode::MalformedCbor,
            format!("protected header: {e}"),
        )
    })?;
    match v
        .as_map()
        .and_then(|m| m.iter().find(|(k, _)| *k == Value::Int(HDR_COMMAND_CLASS)))
    {
        None => Ok(None),
        Some((_, Value::Text(c))) => Ok(Some(c.clone())),
        Some(_) => Err(Rejection::new(
            1,
            ErrorCode::BadHeaderType,
            "command-class must be text",
        )),
    }
}

/// The ATEP-R profile.
pub struct AtepR;

/// The one instance, for `policy.profiles = vec![&PROFILE]`.
pub static PROFILE: AtepR = AtepR;

impl Profile for AtepR {
    fn switch(&self) -> &'static str {
        SWITCH
    }

    fn check_envelope(&self, view: &EnvelopeView<'_>) -> Result<(), Rejection> {
        if !view.encrypted {
            return Err(Rejection::new(
                1,
                ErrorCode::Profile("atep_r_unencrypted"),
                "ATEP-R envelopes MUST be sign-then-encrypt",
            ));
        }
        match class_text(view.protected)? {
            None => Err(Rejection::new(
                1,
                ErrorCode::Profile("missing_command_class"),
                "command-class (-70014) is REQUIRED in ATEP-R envelopes",
            )),
            Some(c) if CommandClass::parse(&c).is_none() => Err(Rejection::new(
                1,
                ErrorCode::Profile("unknown_command_class"),
                format!("`{c}` is not an ATEP-R command class"),
            )),
            Some(_) => Ok(()),
        }
    }

    fn requirements(&self, view: &VerifiedView<'_>) -> Vec<Requirement> {
        // Presence and validity of the class were checked at step 1.
        let class = class_text(view.protected)
            .ok()
            .flatten()
            .and_then(|c| CommandClass::parse(&c))
            .expect("checked at step 1");
        let estop = class == CommandClass::Safety && is_estop(view.payload);
        vec![requirements(class, estop, view.recipient)]
    }

    fn result_members(&self, view: &VerifiedView<'_>) -> Vec<(String, serde_json::Value)> {
        match class_text(view.protected) {
            Ok(Some(c)) => vec![("command_class".to_string(), c.into())],
            _ => Vec::new(),
        }
    }

    fn validate_claim(&self, att: &Attestation) -> Option<Result<(), String>> {
        if att.claim != rc::SAFETY_CERTIFIED {
            return None;
        }
        Some(if att.evidence.is_none() {
            Err(format!("claim `{}` requires an evidence hash", att.claim))
        } else {
            Ok(())
        })
    }
}

/// The receiving robot's decision.
#[derive(Debug)]
pub enum Outcome {
    /// Verified and authorized: act on the payload.
    Honor(Box<Verified>),
    /// Not verifiable: ignore the message and continue the last safe behavior.
    Ignore(Rejection),
}

/// Verify an ATEP-R envelope and turn the result into the fail-safe decision. The policy must have the profile
/// installed (`policy.profiles = vec![&PROFILE]`) and its switch on.
pub fn enforce(data: &[u8], policy: &Policy, now: i64) -> Outcome {
    match verify(data, policy, now) {
        Ok(v) => Outcome::Honor(Box::new(v)),
        Err(r) => Outcome::Ignore(r),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_old_claim_names_are_pointed_at_the_new_ones() {
        let h = legacy_claim_hint("robotics/fleet-member").unwrap();
        assert!(
            h.contains("R/fleet-member") && h.contains("https://atep.dev/claims/R/fleet-member"),
            "{h}"
        );
        assert!(legacy_claim_hint("https://atep.dev/claims/robotics/peer-motion").is_some());
        assert!(legacy_claim_hint("R/fleet-member").is_none());
        assert!(legacy_claim_hint("audited").is_none());
        assert!(legacy_claim_hint("https://example.com/claims/robotics/x").is_none());
    }

    #[test]
    fn class_names_round_trip() {
        for c in CommandClass::ALL {
            assert_eq!(CommandClass::parse(c.as_str()), Some(c));
        }
        assert_eq!(CommandClass::parse("Motion"), None);
        assert_eq!(CommandClass::parse(""), None);
    }

    #[test]
    fn estop_detection() {
        let p = Value::Map(vec![(Value::text("command"), Value::text("e-stop"))]).encode();
        assert!(is_estop(&p));
        let q = Value::Map(vec![(Value::text("command"), Value::text("geofence"))]).encode();
        assert!(!is_estop(&q));
        assert!(!is_estop(b"\xff"));
        assert!(!is_estop(&Value::Int(1).encode()));
    }

    #[test]
    fn table_shape() {
        let local = AgentId([1; 32]);
        assert_eq!(
            requirements(CommandClass::Telemetry, false, None)
                .groups
                .len(),
            1
        );
        assert_eq!(
            requirements(CommandClass::Sensor, false, None).groups[0].len(),
            2
        );
        assert_eq!(
            requirements(CommandClass::Motion, false, None).groups.len(),
            1
        );
        assert_eq!(
            requirements(CommandClass::Motion, false, Some(local))
                .groups
                .len(),
            2
        );
        assert_eq!(
            requirements(CommandClass::Actuation, false, None).groups[0].len(),
            2
        );
        let estop = requirements(CommandClass::Safety, true, None);
        assert!(estop.relax_expiry);
        assert_eq!(estop.groups.len(), 2);
        let geo = requirements(CommandClass::Safety, false, None);
        assert!(!geo.relax_expiry);
        assert_eq!(geo.groups.len(), 1);
        // fail-safe SRL handling
        assert_eq!(
            requirements(CommandClass::Motion, false, None).srl,
            SrlPolicy::STRICT
        );
        assert_eq!(
            requirements(CommandClass::Actuation, false, None).srl,
            SrlPolicy::STRICT
        );
        assert_eq!(
            requirements(CommandClass::Telemetry, false, None).srl,
            SrlPolicy::LENIENT
        );
        assert_eq!(
            requirements(CommandClass::Safety, true, None).srl,
            SrlPolicy::LENIENT
        );
    }
}
