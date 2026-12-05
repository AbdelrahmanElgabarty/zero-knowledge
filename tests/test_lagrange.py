import secrets
import unittest

from treasury.config import Q
from treasury.sharing import lagrange_coefficient, make_shares


def deal(t, n=5):
    secret = secrets.randbelow(Q - 1) + 1
    _, shares = make_shares(secret, t, n, Q)          # shares[i - 1] belongs to member i
    return secret, {i: shares[i - 1] for i in range(1, n + 1)}


class TestLagrangeCoefficient(unittest.TestCase):
    def test_weights_rebuild_secret(self):
        s, sh = deal(3)
        for S in [[1, 3, 5], [2, 4, 5], [1, 2, 3], [3, 4, 5], [5, 3, 1]]:
            self.assertEqual(sum(lagrange_coefficient(i, S, Q) * sh[i] for i in S) % Q, s)

    def test_two_points_are_not_enough_for_degree_two(self):
        s, sh = deal(3)
        self.assertNotEqual(sum(lagrange_coefficient(i, [1, 2], Q) * sh[i] for i in (1, 2)) % Q, s)

    def test_other_t(self):
        for t, S in [(2, [2, 4]), (4, [1, 2, 3, 5]), (1, [1])]:
            s, sh = deal(t)
            self.assertEqual(sum(lagrange_coefficient(i, S, Q) * sh[i] for i in S) % Q, s)

    def test_known_value(self):
        # S = {1, 2, 3}: lambda_1 = 3, lambda_2 = -3, lambda_3 = 1 (mod q)
        self.assertEqual(lagrange_coefficient(1, [1, 2, 3], Q), 3)
        self.assertEqual(lagrange_coefficient(2, [1, 2, 3], Q), Q - 3)
        self.assertEqual(lagrange_coefficient(3, [1, 2, 3], Q), 1)

    def test_bad_inputs_are_refused(self):
        for args in [(4, [1, 2, 3]), (1, []), (1, [1, 1, 2]), (0, [0, 1]), (1, [1, -2]), (1, [True, 2])]:
            with self.assertRaises(ValueError, msg=str(args)):
                lagrange_coefficient(args[0], args[1], Q)
        with self.assertRaises(ValueError):
            lagrange_coefficient(1, [1, 2], 1)


if __name__ == "__main__":
    unittest.main()
