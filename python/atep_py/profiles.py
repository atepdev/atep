"""The generic profile interface of the core (spec section 17).

A profile is an object with a `switch` (the name of the boolean trust policy member that turns it on, for
example `atep_r`) and four hooks, the only places where a profile acts:

  check_step1(prot, encrypted)       end of step 1: raise core_errors.Reject(1, <profile error code>)
  requirements(signed, receiver)     step 9, after the policy rules: a list of Requirement
  check_attestation(payload)         candidate validation: False means attestation_schema_invalid
  result_members(signed)             extra members of a positive result (a dict)

A profile never sees an envelope the core rejected and cannot skip a step. `claim_types` is the set of full
claim URIs the profile defines, used by log admission."""


class Requirement(object):
    """One requirement a profile adds at step 9.

    alternatives: a list of alternatives; each alternative is a list of (claim URI, data_check or None),
                  where data_check(data) -> bool is applied to the `data` of the claim attestation.
    srl_mode:     (on_stale, on_missing), each "fail-closed" or "fail-open"; it replaces the policy's
                  setting for every issuer in the chain of this requirement.
    ignore_expiry: when True the `expires-at` of the attestations relied on is not compared with the clock.
    """

    def __init__(self, alternatives, srl_mode=("fail-closed", "fail-closed"), ignore_expiry=False):
        self.alternatives = alternatives
        self.srl_mode = srl_mode
        self.ignore_expiry = ignore_expiry


class Profile(object):
    """Base class: a profile that does nothing."""
    code = ""
    switch = ""
    claim_types = frozenset()

    def check_step1(self, prot, encrypted):
        pass

    def requirements(self, signed, receiver):
        return []

    def check_attestation(self, payload):
        return True

    def result_members(self, signed):
        return {}


class ProfileSet(Profile):
    """Several profiles active at once (spec section 17, "Several profiles"). They act at each of the four
    places in ascending bytewise order of their switch names, whatever order they were given in. A profile can
    only add: the first step 1 rejection, the first failing requirement and any candidate rejection count,
    and the result members are merged in that order."""

    def __init__(self, profiles):
        self.profiles = tuple(sorted(profiles, key=lambda p: p.switch.encode("utf-8")))
        self.switch = ",".join(p.switch for p in self.profiles)
        self.claim_types = frozenset().union(*[p.claim_types for p in self.profiles])

    def check_step1(self, prot, encrypted):
        for p in self.profiles:
            p.check_step1(prot, encrypted)

    def requirements(self, signed, receiver):
        out = []
        for p in self.profiles:
            out.extend(p.requirements(signed, receiver))
        return out

    def check_attestation(self, payload):
        return all(p.check_attestation(payload) for p in self.profiles)

    def result_members(self, signed):
        out = {}
        for p in self.profiles:
            out.update(p.result_members(signed))
        return out
