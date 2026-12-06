"""Unit tests for Milestone 2 Shamir sharing, commitments, and parameters."""
import itertools
import secrets
import unittest

from treasury.config import G, P, Q
from treasury.sharing import (
    evaluate_polynomial,
    lagrange_coefficient,
    make_commitments,
    make_shares,
    vault_public_key,
    verification_key,
    verify_share,
)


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


class CommitmentsAndVerificationKeysTests(unittest.TestCase):
    def test_commitments_match_shares_and_vault_key(self):
        secret = 1 + secrets.randbelow(Q - 1)
        coeffs, shares = make_shares(secret, t=3, n=5, q=Q)
        commitments = make_commitments(coeffs, P, G)
        self.assertEqual(len(commitments), 3)
        self.assertEqual(vault_public_key(commitments), pow(G, secret, P))
        for i, s_i in enumerate(shares, start=1):
            h_i = verification_key(i, commitments, P, Q)
            self.assertEqual(pow(G, s_i, P), h_i)
            # Changing the share breaks the equality
            self.assertNotEqual(pow(G, (s_i + 1) % Q, P), h_i)

    def test_general_t_commitments(self):
        for t, n in [(2, 4), (4, 5)]:
            with self.subTest(t=t, n=n):
                secret = 1 + secrets.randbelow(Q - 1)
                coeffs, shares = make_shares(secret, t=t, n=n, q=Q)
                commitments = make_commitments(coeffs, P, G)
                self.assertEqual(len(commitments), t)
                for i, s_i in enumerate(shares, start=1):
                    self.assertEqual(pow(G, s_i, P), verification_key(i, commitments, P, Q))


class VerifyShareTests(unittest.TestCase):
    def test_valid_share_accepted_and_tampered_share_rejected(self):
        secret = 1 + secrets.randbelow(Q - 1)
        coeffs, shares = make_shares(secret, t=3, n=5, q=Q)
        commitments = make_commitments(coeffs, P, G)
        for i, s_i in enumerate(shares, start=1):
            self.assertTrue(verify_share(s_i, i, commitments, P, Q, G))
            self.assertFalse(verify_share((s_i + 1) % Q, i, commitments, P, Q, G))
            self.assertFalse(verify_share(s_i, (i % 5) + 1, commitments, P, Q, G))

    def test_out_of_range_and_bad_inputs_return_false_without_raising(self):
        secret = 1 + secrets.randbelow(Q - 1)
        coeffs, shares = make_shares(secret, t=3, n=5, q=Q)
        commitments = make_commitments(coeffs, P, G)
        self.assertFalse(verify_share(-1, 1, commitments, P, Q, G))
        self.assertFalse(verify_share(Q, 1, commitments, P, Q, G))
        self.assertFalse(verify_share(shares[0] + Q, 1, commitments, P, Q, G))
        self.assertFalse(verify_share(shares[0], 0, commitments, P, Q, G))
        self.assertFalse(verify_share(shares[0], 1, [], P, Q, G))
        self.assertFalse(verify_share(shares[0], 1, [1, commitments[1], commitments[2]], P, Q, G))


class ParameterizedThresholdTests(unittest.TestCase):
    def test_other_t_and_n_with_real_lagrange_and_verify_share(self):
        for t, n in [(1, 3), (2, 4), (3, 5), (4, 5), (5, 5)]:
            with self.subTest(t=t, n=n):
                secret = 1 + secrets.randbelow(Q - 1)
                coeffs, shares = make_shares(secret, t=t, n=n, q=Q)
                commitments = make_commitments(coeffs, P, G)
                self.assertEqual(len(commitments), t)
                self.assertEqual(len(shares), n)
                for i, s_i in enumerate(shares, start=1):
                    self.assertTrue(verify_share(s_i, i, commitments, P, Q, G))
                # Any subset of size t recovers s using real lagrange_coefficient
                for subset in itertools.combinations(range(1, n + 1), t):
                    selected = list(subset)
                    recovered = sum(
                        lagrange_coefficient(i, selected, Q) * shares[i - 1]
                        for i in selected
                    ) % Q
                    self.assertEqual(recovered, secret)


if __name__ == "__main__":
    unittest.main()