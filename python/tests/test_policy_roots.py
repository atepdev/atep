"""A rule may name only a root that the policy lists (spec section 7).

Every vector passed without this check, so it has a test of its own.
"""

import copy
import json
import os
import unittest

from atep_py import profile_n, profile_r, verify

VECTORS = os.path.join(
    os.environ.get("ATEP_VECTORS") or os.path.join(os.path.dirname(__file__), "..", "..", "vectors"),
    "chain-positive",
)


def one_root_vector():
    for name in sorted(os.listdir(VECTORS)):
        if not name.endswith(".expected.json"):
            continue
        with open(os.path.join(VECTORS, name)) as f:
            meta = json.load(f)
        trust = meta["inputs"].get("policy", {}).get("trust")
        if meta["expected"]["ok"] and trust and len(trust.get("roots", [])) == 1 and trust.get("rules"):
            with open(os.path.join(VECTORS, name.replace(".expected.json", ".cbor")), "rb") as f:
                return f.read(), meta["inputs"]["policy"]
    raise AssertionError("no chain vector with one root")


class RuleRoot(unittest.TestCase):
    def run_policy(self, roots_listed):
        raw, policy = one_root_vector()
        policy = copy.deepcopy(policy)
        trust = policy["trust"]
        root = trust["roots"][0]
        trust["rules"] = [dict(rule, root=root) for rule in trust["rules"]]
        if not roots_listed:
            trust["roots"] = []
        return verify.verify_json(raw, policy, (profile_n.ATEP_N, profile_r.ATEP_R))

    def test_a_listed_root_is_accepted(self):
        self.assertTrue(self.run_policy(True)["ok"])

    def test_an_unlisted_root_is_an_invalid_policy(self):
        got = self.run_policy(False)
        self.assertEqual((got["ok"], got["step"], got["error"]), (False, 9, "policy_invalid"))


if __name__ == "__main__":
    unittest.main()
