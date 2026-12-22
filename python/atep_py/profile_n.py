"""ATEP-N, Nate's Law (spec/profiles/atep-n.md, Draft 00, PROVISIONAL), as a profile of the core.

The rule: no agent may create a unimatrix on its own. A message of content type
`application/atep-unimatrix-create+cbor` is accepted only from a signer who holds an
`N/unimatrix-creator` grant for the unimatrix named in its payload (and, if the grant is bound to a
roster, the same roster). The profile acts at step 9 (one requirement, fail closed on a stale or missing
revocation list), at candidate validation (the data of the grant) and in the result (`unimatrix`).
Rules 4 to 6 of the profile (receiver memory, ignoring unchecked messages) belong to the receiving agent."""
from . import cbor
from .claims import CLAIMS
from .profiles import Profile, Requirement

CODE = "N"
SWITCH = "atep_n"
CONTENT_TYPE = "application/atep-unimatrix-create+cbor"
NAMESPACE = CLAIMS + CODE + "/"
UNIMATRIX_CREATOR = NAMESPACE + "unimatrix-creator"
CLAIM_TYPES = frozenset((UNIMATRIX_CREATOR,))

_CLOSED = ("fail-closed", "fail-closed")


def _name_ok(v):
    return isinstance(v, str) and 1 <= len(v.encode("utf-8")) <= 64


def _roster_ok(v):
    return isinstance(v, bytes) and len(v) == 32


def _payload(signed):
    """The creation payload as a dict, or None when it is not a map with a valid name (and roster)."""
    try:
        p = cbor.loads(signed.payload_bytes)
    except cbor.CborError:
        return None
    if not isinstance(p, dict) or not _name_ok(p.get("unimatrix")):
        return None
    if "roster" in p and not _roster_ok(p["roster"]):
        return None
    return p


class AtepN(Profile):
    code = CODE
    switch = SWITCH
    claim_types = CLAIM_TYPES

    def requirements(self, signed, receiver):
        if signed.content_type != CONTENT_TYPE:
            return []
        p = _payload(signed)

        def grant_ok(data):
            if p is None:                      # a payload that is not valid can match no grant
                return False
            if data.get("unimatrix") != p["unimatrix"]:
                return False
            return "roster" not in data or data["roster"] == p.get("roster")
        return [Requirement([[(UNIMATRIX_CREATOR, grant_ok)]], _CLOSED)]

    def check_attestation(self, payload):
        if payload.get("claim") != UNIMATRIX_CREATOR:
            return True
        data = payload.get("data")
        if not isinstance(data, dict) or not set(data) <= {"unimatrix", "roster"}:
            return False
        if not _name_ok(data.get("unimatrix")):
            return False
        return "roster" not in data or _roster_ok(data["roster"])

    def result_members(self, signed):
        if signed.content_type != CONTENT_TYPE:
            return {}
        p = _payload(signed)
        return {"unimatrix": p["unimatrix"]} if p is not None else {}


ATEP_N = AtepN()
