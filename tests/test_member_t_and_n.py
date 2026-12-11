"""M2-43: the member works for any threshold t and number of members n.

The member assumes neither M1..M5 nor t = 3: its index i comes from its name Mi,
and t and n come from the founder's signed commitments (exactly t values C_k).
Runs against the real server with real commitments, vault and opening.
"""
import unittest

from treasury import member
from treasury.config import P

from tests.test_member_send_share import SendShareTestCase


class AnyTAndNTests(SendShareTestCase):
    def check_and_send(self, t, n, i):
        """Member Mi of n, threshold t: share check OK, decryption share accepted."""
        self.setup_treasury(t=t, n=n)
        self.start_opening(f"M{i}")
        c = self.client(f"M{i}")
        self.assertTrue(c.check_share(self.member_share(i)))
        self.assertTrue(c.send_decryption_share(self.member_share(i)))
        self.assertEqual(self.stored(), [i])
        opening = self.server.state.current_opening()
        self.assertEqual(opening.shares[i].d, pow(self.c1, self.shares[i - 1], P))
        self.assertIn(f"(t={t} n={n}) g^(s_{i}) = h_{i}: OK", self.text(f"M{i}"))

    def test_member_4_of_5(self):  # the ticket's first case
        self.check_and_send(t=3, n=5, i=4)

    def test_member_2_of_4(self):  # the ticket's second case
        self.check_and_send(t=2, n=4, i=2)

    def test_other_thresholds_and_sizes(self):
        for t, n, i in ((4, 5, 5), (5, 8, 7), (1, 1, 1), (5, 5, 5), (6, 12, 10)):
            with self.subTest(t=t, n=n, i=i):
                self.setUp()
                self.check_and_send(t, n, i)

    def test_the_commitments_say_how_many_C_k_there_are(self):
        self.setup_treasury(t=6, n=12)
        t, n, C = self.client("M11").get_commitments()
        self.assertEqual((t, n, len(C)), (6, 12, 6))

    def test_any_t_of_n_members_reach_t_stored_shares(self):
        self.setup_treasury(t=4, n=7)
        self.start_opening("M7")
        for i in (2, 3, 6, 7):
            self.assertTrue(self.client(f"M{i}").send_decryption_share(self.member_share(i)))
        self.assertEqual(self.stored(), [2, 3, 6, 7])

    def test_an_index_above_n_fails_the_check(self):
        self.setup_treasury(t=2, n=4)
        self.assertFalse(self.client("M6").check_share(member.Share(6, 12345)))


class MemberNameTests(unittest.TestCase):
    def test_index_comes_from_the_name_for_any_i(self):
        for name, i in (("M1", 1), ("M5", 5), ("M7", 7), ("M10", 10), ("M123", 123)):
            self.assertEqual(member.member_index(name), i)
        for bad in ("M0", "M", "m3", "M03", "server", "M-1"):
            with self.assertRaises(ValueError):
                member.member_index(bad)

    def test_command_line_accepts_names_beyond_m5(self):
        args = member.build_parser().parse_args(["--name", "M12", "--send-share"])
        self.assertEqual(args.name, "M12")
        self.assertNotIn("M5", member.build_parser().format_help())


if __name__ == "__main__":
    unittest.main()
