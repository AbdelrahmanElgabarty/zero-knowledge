"""Server side of the login proofs, in the real RFC 3526 group."""
import unittest

from treasury.config import G, P, Q
from treasury.login import (
    make_interactive_commitment, make_interactive_response,
    make_noninteractive_response, register_login_secret,
    verify_interactive_login, verify_noninteractive_login,
)


class VerifyLoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = register_login_secret("M1", P, Q, G)

    def interactive_proof(self, e=2**100 + 7):
        k, R = make_interactive_commitment(P, Q, G)
        return R, make_interactive_response(self.x_M, k, e, Q), e

    def test_good_interactive_proof_accepted(self):
        R, z, e = self.interactive_proof()
        self.assertTrue(verify_interactive_login(R, z, e, self.X_M, P, Q, G))

    def test_bad_proof_rejected(self):
        R, z, e = self.interactive_proof()
        self.assertFalse(verify_interactive_login(R, (z + 1) % Q, e, self.X_M, P, Q, G))
        self.assertFalse(verify_interactive_login(R, z, e + 1, self.X_M, P, Q, G))
        other_X = register_login_secret("M2", P, Q, G)[1]
        self.assertFalse(verify_interactive_login(R, z, e, other_X, P, Q, G))

    def test_invalid_group_elements_rejected(self):
        R, z, e = self.interactive_proof()
        not_in_subgroup = 11  # 1 < 11 < p but 11^q != 1 (a non-residue mod p)
        self.assertNotEqual(pow(not_in_subgroup, Q, P), 1)
        for bad in (0, 1, P - 1, P, P + 1, not_in_subgroup, -4, "4", None, 4.0):
            self.assertFalse(verify_interactive_login(bad, z, e, self.X_M, P, Q, G), bad)
            self.assertFalse(verify_interactive_login(R, z, e, bad, P, Q, G), bad)

    def test_identity_commitment_with_zero_secret_attack_rejected(self):
        # R = 1 and z = 0 would satisfy the equation for X_M = 1 if elements were unchecked
        self.assertFalse(verify_interactive_login(1, 0, 5, 1, P, Q, G))

    def test_bad_z_and_e_types_rejected(self):
        R, z, e = self.interactive_proof()
        for bad_z in (-1, Q, z + Q, "1", None, True):
            self.assertFalse(verify_interactive_login(R, bad_z, e, self.X_M, P, Q, G), bad_z)
        for bad_e in (-1, "1", None, 1.5):
            self.assertFalse(verify_interactive_login(R, z, bad_e, self.X_M, P, Q, G), bad_e)

    def test_noninteractive_proof_accepted_for_its_inputs_only(self):
        N = 2**127 + 1
        R, z = make_noninteractive_response("M1", self.x_M, self.X_M, N, P, Q, G)
        self.assertTrue(verify_noninteractive_login("M1", R, z, N, self.X_M, P, Q, G))
        self.assertFalse(verify_noninteractive_login("M2", R, z, N, self.X_M, P, Q, G))
        self.assertFalse(verify_noninteractive_login("M1", R, z, N + 1, self.X_M, P, Q, G))
        self.assertFalse(verify_noninteractive_login("M1", R, (z + 1) % Q, N, self.X_M, P, Q, G))

    def test_noninteractive_invalid_group_element_rejected(self):
        self.assertFalse(verify_noninteractive_login("M1", 1, 0, 5, self.X_M, P, Q, G))
        self.assertFalse(verify_noninteractive_login("M1", 4, 0, 5, 1, P, Q, G))


if __name__ == "__main__":
    unittest.main()
