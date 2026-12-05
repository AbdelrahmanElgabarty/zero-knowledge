import secrets
import unittest

from treasury import decryption as dec
from treasury.config import g, p, q


def make_club(t, n):
    """Self-contained dealer (independent of Engy's code): returns s, shares, h_i, h."""
    coeffs = [secrets.randbelow(q - 1) + 1 for _ in range(t)]
    f = lambda i: sum(a * pow(i, k, q) for k, a in enumerate(coeffs)) % q
    shares = {i: f(i) for i in range(1, n + 1)}
    h_i = {i: pow(g, s, p) for i, s in shares.items()}
    return coeffs[0], shares, h_i, pow(g, coeffs[0], p)


def make_ciphertext(h):
    """ElGamal without the vault file: returns m, c1, c2."""
    m = pow(g, secrets.randbelow(q - 1) + 1, p)
    r = secrets.randbelow(q - 1) + 1
    return m, pow(g, r, p), m * pow(h, r, p) % p

class TestMakeDecShare(unittest.TestCase):
    def setUp(self):
        self.s, self.shares, self.h_i, self.h = make_club(3, 5)
        self.m, self.c1, self.c2 = make_ciphertext(self.h)

    def test_fields_are_lowercase_hex(self):
        sh = dec.make_dec_share(1, self.shares[1], self.c1, self.h_i[1])
        self.assertEqual(set(sh), {"d", "T1", "T2", "z"})
        for v in sh.values():
            self.assertEqual(v, v.lower())
            int(v, 16)

    def test_d_is_c1_to_the_share(self):
        sh = dec.make_dec_share(2, self.shares[2], self.c1, self.h_i[2])
        self.assertEqual(int(sh["d"], 16), pow(self.c1, self.shares[2], p))

    def test_proof_equations_hold(self):
        i = 4
        sh = dec.make_dec_share(i, self.shares[i], self.c1, self.h_i[i])
        d, T1, T2, z = (int(sh[k], 16) for k in ("d", "T1", "T2", "z"))
        e = dec.H("dec", i, self.c1, self.h_i[i], d, T1, T2)
        self.assertEqual(pow(g, z, p), T1 * pow(self.h_i[i], e, p) % p)
        self.assertEqual(pow(self.c1, z, p), T2 * pow(d, e, p) % p)

    def test_cheater_d_is_changed(self):
        bad = pow(self.c1, self.shares[3], p) * g % p
        sh = dec.make_dec_share(3, self.shares[3], self.c1, self.h_i[3], d=bad)
        self.assertEqual(int(sh["d"], 16), bad)

    def test_bad_c1_is_refused_before_the_share_is_used(self):
        for bad in (0, 1, p - 1, p):
            with self.assertRaises(ValueError, msg=f"c1={bad}"):
                dec.make_dec_share(1, self.shares[1], bad, self.h_i[1])

    def test_valid_c1_is_still_accepted(self):
        self.assertIn("d", dec.make_dec_share(1, self.shares[1], self.c1, self.h_i[1]))

    def test_proofs_are_fresh(self):
        a = dec.make_dec_share(1, self.shares[1], self.c1, self.h_i[1])
        b = dec.make_dec_share(1, self.shares[1], self.c1, self.h_i[1])
        self.assertNotEqual(a["T1"], b["T1"])


if __name__ == "__main__":
    unittest.main()
