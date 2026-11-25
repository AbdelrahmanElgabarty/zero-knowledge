"""Member side of the login proofs.

The functions take p, q, g as arguments, so these tests use a small safe-prime
group of their own and need nothing from config.py. It is a test group only.
"""
import unittest

from treasury.encoding import H
from treasury.login import (
    make_interactive_commitment, make_interactive_response,
    make_noninteractive_response, register_login_secret,
)

q = 0xf9e968543298fdf7f50052f8e9d4a8780f9df4fec65054658744850ce5ae05c5
p = 2 * q + 1
g = 4


def accepts(R, z, e, X_M):
    """The server's check from the handout: g^z = R * X_M^e mod p."""
    return pow(g, z, p) == R * pow(X_M, e, p) % p


class LoginTests(unittest.TestCase):
    def setUp(self):
        self.x_M, self.X_M = register_login_secret("M1", p, q, g)

    def test_registration_gives_a_group_element(self):
        self.assertTrue(0 < self.x_M < q)
        self.assertEqual(self.X_M, pow(g, self.x_M, p))
        self.assertTrue(1 < self.X_M < p and pow(self.X_M, q, p) == 1)

    def test_interactive_login_is_accepted(self):
        for e in (0, 1, 2**127 + 5, 2**128 - 1):
            k, R = make_interactive_commitment(p, q, g)
            self.assertTrue(accepts(R, make_interactive_response(self.x_M, k, e, q), e, self.X_M))

    def test_wrong_secret_or_challenge_is_not_accepted(self):
        k, R = make_interactive_commitment(p, q, g)
        z = make_interactive_response(self.x_M, k, 12345, q)
        self.assertFalse(accepts(R, z, 12346, self.X_M))
        wrong = make_interactive_response((self.x_M + 1) % q, k, 12345, q)
        self.assertFalse(accepts(R, wrong, 12345, self.X_M))

    def test_noninteractive_login_is_accepted_for_its_name_and_nonce_only(self):
        N = 2**127 + 99
        R, z = make_noninteractive_response("M1", self.x_M, self.X_M, N, p, q, g)
        self.assertTrue(accepts(R, z, H("login", "M1", self.X_M, R, N, q=q), self.X_M))
        self.assertFalse(accepts(R, z, H("login", "M2", self.X_M, R, N, q=q), self.X_M))
        self.assertFalse(accepts(R, z, H("login", "M1", self.X_M, R, N + 1, q=q), self.X_M))

    def test_every_secret_is_fresh(self):
        self.assertNotEqual(register_login_secret("M1", p, q, g), (self.x_M, self.X_M))
        self.assertNotEqual(make_interactive_commitment(p, q, g), make_interactive_commitment(p, q, g))
        first = make_noninteractive_response("M1", self.x_M, self.X_M, 7, p, q, g)
        self.assertNotEqual(first, make_noninteractive_response("M1", self.x_M, self.X_M, 7, p, q, g))


if __name__ == "__main__":
    unittest.main()
