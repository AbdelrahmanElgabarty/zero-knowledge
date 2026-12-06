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

class TestVerifyDecShare(unittest.TestCase):
    def setUp(self):
        self.s, self.shares, self.h_i, self.h = make_club(3, 5)
        self.m, self.c1, self.c2 = make_ciphertext(self.h)

    def share(self, i, **kw):
        return dec.make_dec_share(i, self.shares[i], self.c1, self.h_i[i], **kw)

    def test_honest_share_verifies(self):
        for i in range(1, 6):
            ok, e = dec.verify_dec_share(i, self.c1, self.h_i[i], self.share(i))
            self.assertTrue(ok)
            self.assertIsNotNone(e)

    def test_cheating_d_times_g_fails(self):             # attack A5
        bad = pow(self.c1, self.shares[3], p) * g % p
        self.assertFalse(dec.verify_dec_share(3, self.c1, self.h_i[3], self.share(3, d=bad))[0])

    def test_tampered_fields_fail(self):
        sh = self.share(2)
        for key in ("d", "T1", "T2", "z"):
            t = dict(sh)
            t[key] = format((int(sh[key], 16) + 1) % p, "x")
            self.assertFalse(dec.verify_dec_share(2, self.c1, self.h_i[2], t)[0], key)

    def test_missing_or_bad_fields_fail(self):
        sh = self.share(2)
        self.assertFalse(dec.verify_dec_share(2, self.c1, self.h_i[2], {"d": sh["d"]})[0])
        self.assertFalse(dec.verify_dec_share(2, self.c1, self.h_i[2], {**sh, "d": "XYZ"})[0])
        self.assertFalse(dec.verify_dec_share(2, self.c1, self.h_i[2], {**sh, "d": "1"})[0])

    def test_wrong_member_index_fails(self):
        self.assertFalse(dec.verify_dec_share(4, self.c1, self.h_i[4], self.share(3))[0])

    def test_share_not_matching_commitments_fails(self):  # attack A6: bad share for M4
        bad = dec.make_dec_share(4, (self.shares[4] + 1) % q, self.c1, self.h_i[4])
        self.assertFalse(dec.verify_dec_share(4, self.c1, self.h_i[4], bad)[0])

class TestCombine(unittest.TestCase):
    def setUp(self):
        self.s, self.shares, self.h_i, self.h = make_club(3, 5)
        self.m, self.c1, self.c2 = make_ciphertext(self.h)
        self.d = {i: pow(self.c1, s, p) for i, s in self.shares.items()}
 
    def test_two_different_sets_give_the_same_m(self):
        for S in [(1, 3, 5), (2, 4, 5), (1, 2, 3)]:
            self.assertEqual(dec.combine(self.c2, self.d, S), self.m)
 
    def test_two_shares_give_a_wrong_m(self):
        self.assertNotEqual(dec.combine(self.c2, self.d, (1, 2)), self.m)
 
    def test_cheater_gives_a_wrong_m(self):
        d = dict(self.d)
        d[3] = d[3] * g % p
        self.assertNotEqual(dec.combine(self.c2, d, (1, 3, 5)), self.m)
 
    def test_other_t_and_n(self):
        for t, n, S in [(2, 4, (2, 4)), (4, 5, (1, 2, 3, 5)), (1, 1, (1,))]:
            s, shares, _, h = make_club(t, n)
            m, c1, c2 = make_ciphertext(h)
            d = {i: pow(c1, shares[i], p) for i in S}
            self.assertEqual(dec.combine(c2, d, S), m, (t, n))
 
 
if __name__ == "__main__":
    unittest.main()
