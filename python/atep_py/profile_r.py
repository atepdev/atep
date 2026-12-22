"""ATEP-R, the robotics profile (spec/profiles/atep-r.md), as a profile of the core (spec section 17).

Everything specific to ATEP-R lives here: the command classes and the header -70014, the three step 1
errors, the claim types under https://atep.dev/claims/R/, the per class requirements with their revocation
list behavior, the e-stop exception, the evidence rule of `safety-certified` and the `command_class`
member of the result. Use `AtepR()` (or the module level `ATEP_R`) as a profile of the verifier."""
from . import cbor
from .claims import CLAIMS
from .core_errors import Reject
from .profiles import Profile, Requirement

CODE = "R"
SWITCH = "atep_r"
HEADER_COMMAND_CLASS = -70014
CLASSES = ("telemetry", "sensor", "coordination", "motion", "actuation", "safety", "maintenance")
NAMESPACE = CLAIMS + CODE + "/"

FLEET_MEMBER = NAMESPACE + "fleet-member"
FLEET_CONTROLLER = NAMESPACE + "fleet-controller"
SAFETY_CERTIFIED = NAMESPACE + "safety-certified"
SENSOR_SOURCE = NAMESPACE + "sensor-source"
SAFETY_AUTHORITY = NAMESPACE + "safety-authority"
MAINTENANCE_AUTHORITY = NAMESPACE + "maintenance-authority"
PEER_MOTION = NAMESPACE + "peer-motion"
CLAIM_TYPES = frozenset((FLEET_MEMBER, FLEET_CONTROLLER, SAFETY_CERTIFIED, SENSOR_SOURCE,
                         SAFETY_AUTHORITY, MAINTENANCE_AUTHORITY, PEER_MOTION))

_OPEN = ("fail-open", "fail-open")
_CLOSED = ("fail-closed", "fail-closed")


def _estop(payload):
    try:
        p = cbor.loads(payload)
    except cbor.CborError:
        return False
    return isinstance(p, dict) and p.get("command") == "e-stop"


class AtepR(Profile):
    code = CODE
    switch = SWITCH
    claim_types = CLAIM_TYPES

    def check_step1(self, prot, encrypted):
        if not encrypted:
            raise Reject(1, "atep_r_unencrypted")
        if HEADER_COMMAND_CLASS not in prot:
            raise Reject(1, "missing_command_class")
        cls = prot[HEADER_COMMAND_CLASS]
        if not isinstance(cls, str):
            raise Reject(1, "bad_header_type", detail="command-class")
        if cls not in CLASSES:
            raise Reject(1, "unknown_command_class")

    def requirements(self, signed, receiver):
        cls = signed.prot[HEADER_COMMAND_CLASS]
        fm = (FLEET_MEMBER, None)
        if cls == "telemetry" or cls == "coordination":
            return [Requirement([[fm]], _OPEN)]
        if cls == "sensor":
            return [Requirement([[fm, (SENSOR_SOURCE, None)]], _OPEN)]
        if cls == "motion":
            def peers_ok(data):
                peers = data.get("peers")
                return isinstance(peers, list) and receiver is not None and receiver in peers
            return [Requirement([[(FLEET_CONTROLLER, None)], [fm, (PEER_MOTION, peers_ok)]], _CLOSED)]
        if cls == "actuation":
            return [Requirement([[(FLEET_CONTROLLER, None), (SAFETY_CERTIFIED, None)]], _CLOSED)]
        if cls == "safety":
            if _estop(signed.payload_bytes):
                return [Requirement([[(SAFETY_AUTHORITY, None)], [fm, (SAFETY_CERTIFIED, None)]],
                                    _OPEN, True)]
            return [Requirement([[(SAFETY_AUTHORITY, None)]], _CLOSED)]
        if cls == "maintenance":
            return [Requirement([[(MAINTENANCE_AUTHORITY, None)]], _CLOSED)]
        raise Reject(1, "unknown_command_class")

    def check_attestation(self, payload):
        if payload.get("claim") == SAFETY_CERTIFIED and "evidence" not in payload:
            return False
        return True

    def result_members(self, signed):
        if HEADER_COMMAND_CLASS in signed.prot:
            return {"command_class": signed.prot[HEADER_COMMAND_CLASS]}
        return {}


ATEP_R = AtepR()
