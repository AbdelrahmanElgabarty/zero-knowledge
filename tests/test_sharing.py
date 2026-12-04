"""Unit tests for Milestone 2 Shamir sharing (M2-01)."""
import itertools
import secrets
import unittest

from treasury.config import Q
from treasury.sharing import evaluate_polynomial, make_shares


def _reconstruct_at_zero(points: list[tuple[int, int]], q: int) -> int:
    """Test-only Lagrange interpolation at x = 0 (real lagrange_coefficient is M2-04)."""
    total = 0
    indices = [i for i, _ in points]
    for i, s_i in points:
        lam = 1
        for j in indices:
            if j != i:
                lam = (lam * j * pow(j - i, -1, q)) % q
        total = (total + lam * s_i) % q
    return total


class PolynomialAndSharesTests(unittest.TestCase):
    def test_evaluate_polynomial_horner(self):
        # f(x) = 5 + 3x + 2x^2 mod 17
        coeffs = [5, 3, 2]
        self.assertEqual(evaluate_polynomial(coeffs, 0, 17), 5)
        self.assertEqual(evaluate_polynomial(coeffs, 1, 17), 10)
        self.assertEqual(evaluate_polynomial(coeffs, 4, 17), (5 + 12 + 32) % 17)

    def test_any_t_shares_recover_secret_and_agree(self):
        secret = secrets.randbelow(Q)
        coeffs, shares = make_shares(secret, t=3, n=5, q=Q)
        self.assertEqual(len(coeffs), 3)
        self.assertEqual(coeffs[0], secret)
        self.assertEqual(len(shares), 5)
        for subset in itertools.combinations(range(1, 6), 3):
            points = [(i, shares[i - 1]) for i in subset]
            self.assertEqual(_reconstruct_at_zero(points, Q), secret)

    def test_t_minus_1_shares_do_not_give_secret(self):
        # Deterministic polynomial with non-zero leading coefficient a_2 = 7
        secret = 123456789
        coeffs = [secret, 987654321, 7]
        shares = [evaluate_polynomial(coeffs, i, Q) for i in range(1, 6)]
        for subset in itertools.combinations(range(1, 6), 2):
            points = [(i, shares[i - 1]) for i in subset]
            self.assertNotEqual(_reconstruct_at_zero(points, Q), secret)

    def test_other_t_and_n_parameters(self):
        for t, n in [(1, 3), (2, 4), (4, 5), (5, 5)]:
            with self.subTest(t=t, n=n):
                secret = secrets.randbelow(Q)
                coeffs, shares = make_shares(secret, t=t, n=n, q=Q)
                self.assertEqual(len(coeffs), t)
                self.assertEqual(len(shares), n)
                points = [(i, shares[i - 1]) for i in range(1, t + 1)]
                self.assertEqual(_reconstruct_at_zero(points, Q), secret)

    def test_invalid_arguments_raise(self):
        with self.assertRaises(ValueError):
            make_shares(10, t=0, n=5, q=Q)
        with self.assertRaises(ValueError):
            make_shares(10, t=6, n=5, q=Q)
        with self.assertRaises(ValueError):
            make_shares(-1, t=3, n=5, q=Q)
        with self.assertRaises(ValueError):
            make_shares(Q, t=3, n=5, q=Q)


if __name__ == "__main__":
    unittest.main()