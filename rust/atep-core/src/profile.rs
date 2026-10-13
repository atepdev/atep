//! The interface between the core and a profile (spec section 17).
//!
//! The core answers who sent an envelope, whether it was altered, which attestations the sender holds and whether they
//! are revoked. A profile says what a payload means and what a receiver must do about it. A profile never changes how
//! the core verifies: it is given three places to act, and the core says exactly when each runs.
//!
//! * [`Profile::check_envelope`] runs at the end of step 1, after every core check of the headers. It may reject, and
//!   the rejection is reported at step 1 with a code that the profile defines ([`ErrorCode::Profile`]).
//! * [`Profile::requirements`] returns requirements that are evaluated at step 9, after the rules of the policy, each
//!   with its own revocation list behavior. They are read from the verified envelope and payload.
//! * [`Profile::result_members`] adds members to a positive result.
//!
//! A profile is switched on by a member of the trust policy that the profile names (for example `atep_r`): a member
//! whose name begins with `atep_` and whose value is a boolean is a profile switch. The core stores it and passes it
//! on, and never acts on it itself. A switch with no profile installed is reported in the result
//! (`profile_not_implemented`) and the envelope is verified under the core rules alone.

use crate::attestation::Attestation;
use crate::envelope::Headers;
use crate::error::Rejection;
use crate::keys::AgentId;
use crate::srl::SrlPolicy;
use crate::trust::Rule;

/// A requirement that a profile adds to step 9: a list of alternatives (each a list of rules that must all hold), with
/// its own behavior for stale or missing revocation lists.
#[derive(Debug)]
pub struct Requirement {
    pub groups: Vec<Vec<Rule>>,
    /// Ignore the expiry of the attestations relied on (the claim is still checked for revocation).
    pub relax_expiry: bool,
    pub srl: SrlPolicy,
}

/// What a profile sees at the end of step 1.
pub struct EnvelopeView<'a> {
    /// The protected header of the signed envelope, exactly as carried (a CBOR map).
    pub protected: &'a [u8],
    /// The headers that the core defines, already parsed.
    pub headers: &'a Headers,
    /// Whether the signed envelope was wrapped in an encrypted one.
    pub encrypted: bool,
}

/// What a profile sees at step 9 and in the result, after steps 1 to 8 have passed.
pub struct VerifiedView<'a> {
    pub protected: &'a [u8],
    pub headers: &'a Headers,
    pub payload: &'a [u8],
    pub encrypted: bool,
    /// The receiving identity, when the envelope was decrypted by this verifier.
    pub recipient: Option<AgentId>,
}

pub trait Profile {
    /// The name of the policy member that switches this profile on, for example `atep_r`.
    fn switch(&self) -> &'static str;

    /// Checks at the end of step 1. Default: none.
    fn check_envelope(&self, _view: &EnvelopeView<'_>) -> Result<(), Rejection> {
        Ok(())
    }

    /// Requirements for step 9. Default: none.
    fn requirements(&self, _view: &VerifiedView<'_>) -> Vec<Requirement> {
        Vec::new()
    }

    /// Members to add to a positive result. Default: none.
    fn result_members(&self, _view: &VerifiedView<'_>) -> Vec<(String, serde_json::Value)> {
        Vec::new()
    }

    /// Checks of the `data` of an attestation whose claim type belongs to this profile, at step 9 (candidate
    /// validation). `None` when the claim type is not the profile's. Default: none.
    fn validate_claim(&self, _att: &Attestation) -> Option<Result<(), String>> {
        None
    }
}
