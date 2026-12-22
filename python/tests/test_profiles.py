import unittest

from atep_py import identity, envelope as E, admission
from atep_py.core import Context, Reject
from atep_py.claims import expand_claim
from atep_py.policy import TrustPolicy
from atep_py.profile_r import AtepR, ATEP_R, HEADER_COMMAND_CLASS, CLAIM_TYPES
from atep_py.profiles import Profile
from atep_py.profile_n import ATEP_N
from atep_py.verify import verify

A = {"ed25519": "11" * 32, "mldsa65": "22" * 32}
B = {"ed25519": "33" * 32, "mldsa65": "44" * 32, "x25519": "55" * 32, "mlkem768": "66" * 64}


class ProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.a = identity.Identity(A)
        cls.b = identity.Identity(B)

    def env(self, extra=None, encrypted=True):
        inner = E.sign(self.a, b"hi", E.CT_DATA if encrypted else E.CT_SRL, bytes(16), 1000, 2000, include_bundle=True,
                       extra_protected=extra)
        if not encrypted:
            return inner
        return E.encrypt(inner, self.b, bytes(range(32)), bytes(32), bytes(12))[0]

    def test_switch_must_be_boolean(self):
        with self.assertRaises(Reject):
            TrustPolicy({"atep_r": "yes"})
        with self.assertRaises(Reject):
            TrustPolicy({"atep_other": 1})
        self.assertEqual(TrustPolicy({"atep_r": True, "atep_x": False}).switches, ["atep_r"])

    def test_core_alone_reports_profile_not_implemented(self):
        r = verify(self.env(), Context(1500, recipient=self.b), {"atep_r": True})
        self.assertEqual(r["profile_not_implemented"], ["atep_r"])
        self.assertNotIn("command_class", r)

    def test_installed_profile_acts_at_step1(self):
        for extra, enc, err in ((None, False, "atep_r_unencrypted"),
                                (None, True, "missing_command_class"),
                                ({HEADER_COMMAND_CLASS: "dance"}, True, "unknown_command_class"),
                                ({HEADER_COMMAND_CLASS: 5}, True, "bad_header_type")):
            with self.assertRaises(Reject) as c:
                verify(self.env(extra, enc), Context(1500, recipient=self.b), {"atep_r": True},
                       profiles=(ATEP_R,))
            self.assertEqual((c.exception.step, c.exception.error), (1, err))

    def test_switch_off_profile_does_nothing(self):
        r = verify(self.env(), Context(1500, recipient=self.b), {"atep_r": False}, profiles=(AtepR(),))
        self.assertNotIn("profile_not_implemented", r)

    def test_core_ignores_label_70014(self):
        r = verify(self.env({HEADER_COMMAND_CLASS: "anything"}), Context(1500, recipient=self.b))
        self.assertTrue(r["ok"])

    def test_generic_profile_result_members(self):
        class P(Profile):
            switch = "atep_z"

            def result_members(self, signed):
                return {"z": 1}
        r = verify(self.env(), Context(1500, recipient=self.b), {"atep_z": True}, profiles=(P(),))
        self.assertEqual(r["z"], 1)
        self.assertNotIn("profile_not_implemented", r)

    def test_short_names(self):
        self.assertEqual(expand_claim("R/fleet-member"), "https://atep.dev/claims/R/fleet-member")
        self.assertEqual(expand_claim("fleet-member"), "https://atep.dev/claims/fleet-member")
        self.assertEqual(len(CLAIM_TYPES), 7)
        self.assertNotIn("https://atep.dev/claims/fleet-member", admission.CORE_CLAIMS)


if __name__ == "__main__":
    unittest.main()

    def test_several_profiles_order_and_not_implemented(self):
        order = []

        class P(Profile):
            def __init__(self, switch):
                self.switch = switch

            def result_members(self, signed):
                order.append(self.switch)
                return {self.switch[5:]: 1}
        ps = (P("atep_r"), P("atep_n"), P("atep_a"))
        r = verify(self.env(), Context(1500, recipient=self.b),
                   {"atep_r": True, "atep_n": True, "atep_q": True}, profiles=ps)
        self.assertEqual(order, ["atep_n", "atep_r"])
        self.assertEqual(list(k for k in r if k in ("n", "r")), ["n", "r"])
        self.assertEqual(r["profile_not_implemented"], ["atep_q"])

    def test_atep_n_other_content_type_is_not_checked(self):
        r = verify(self.env(), Context(1500, recipient=self.b), {"atep_n": True}, profiles=(ATEP_N,))
        self.assertNotIn("unimatrix", r)
        self.assertNotIn("profile_not_implemented", r)

    def test_atep_n_grant_data_check(self):
        c = "https://atep.dev/claims/N/unimatrix-creator"
        self.assertTrue(ATEP_N.check_attestation({"claim": c, "data": {"unimatrix": "u", "roster": bytes(32)}}))
        for bad in ({}, {"unimatrix": ""}, {"unimatrix": "u" * 65}, {"unimatrix": "u", "roster": b"x"},
                    {"unimatrix": "u", "extra": 1}):
            self.assertFalse(ATEP_N.check_attestation({"claim": c, "data": bad}))
        self.assertTrue(ATEP_N.check_attestation({"claim": "https://atep.dev/claims/operator", "data": {}}))
