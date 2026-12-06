"""M2-24: attack A5 damage. A member chosen with --cheat sends d_i * g instead of d_i.

Under --weak no-proof the server stores the wrong d_i without a check, the
combined m is wrong and the vault does not open, and no server log line says
who cheated. Without the weak mode the cheater's proof fails and its share is
rejected. Runs against the real server with a real vault (M2-18).
"""
import unittest
from unittest import mock

from treasury import member
from treasury.config import G, P

from tests.test_weak_no_proof import NO_PROOF, WeakMemberTestCase


class CheatTestCase(WeakMemberTestCase):
    def send(self, i, cheat=False):
        c = self.weak_client(f"M{i}") if self.weak == NO_PROOF else self.client(f"M{i}")
        if cheat:
            c.cheat = True   # honest members keep the default
        return c.send_decryption_share(self.member_share(i))

    def true_d(self, i):
        return pow(self.c1, self.shares[i - 1], P)

    def server_text(self):
        return "\n".join(self.log.lines)


class WeakCheatTests(CheatTestCase):
    weak = NO_PROOF

    def test_m3_cheats_the_share_is_stored_and_the_vault_does_not_open(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertTrue(self.send(1))
        self.assertTrue(self.send(2))
        self.assertTrue(self.send(3, cheat=True))   # accepted: nothing is checked
        opening = self.server.state.current_opening()
        self.assertEqual(sorted(opening.shares), [1, 2, 3])
        self.assertEqual(opening.shares[3].d, self.true_d(3) * G % P)
        self.assertEqual(opening.shares[1].d, self.true_d(1))
        self.assertEqual(self.lines("vault opened"), [])
        [failed] = self.lines("did NOT open")
        self.assertIn("opening with S=[1, 2, 3]:", failed)

    def test_no_server_line_names_the_cheater(self):
        self.setup_treasury()
        self.start_opening("M1")
        for i in (1, 2):
            self.send(i)
        self.send(3, cheat=True)
        text = self.server_text().lower()
        self.assertNotIn("cheat", text)
        [failed] = self.lines("did NOT open")
        self.assertNotIn("M3", failed)
        # the server treats M3's share exactly like the honest ones
        stored = [line for line in self.lines("NO proof checked (weak), stored")]
        self.assertEqual(len(stored), 3)

    def test_the_cheaters_own_log_shows_both_values(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.send(3, cheat=True)
        wrong, true = self.true_d(3) * G % P, self.true_d(3)
        line = [x for x in self.member_logs["M3"].lines if "CHEATING" in x][0]
        self.assertIn(f"sending d={format(wrong, 'x')[:8]} = d_3 * g", line)
        self.assertIn(f"instead of the true d_3={format(true, 'x')[:8]}", line)
        [entry] = self.sent_shares()
        self.assertEqual(entry["body"], {"d": format(wrong, "x")})

    def test_the_examiner_can_make_m4_cheat(self):
        self.setup_treasury()
        self.start_opening("M2")
        for i in (2, 5):
            self.assertTrue(self.send(i))
        self.assertTrue(self.send(4, cheat=True))
        self.assertEqual(self.lines("vault opened"), [])
        self.assertEqual(len(self.lines("did NOT open")), 1)
        self.assertEqual(self.server.state.current_opening().shares[4].d,
                         self.true_d(4) * G % P)

    def test_without_a_cheater_the_same_weak_run_opens(self):
        self.setup_treasury()
        self.start_opening("M1")
        for i in (1, 2, 3):
            self.assertTrue(self.send(i))
        self.assertEqual(len(self.lines("vault opened")), 1)
        self.assertEqual(self.lines("did NOT open"), [])
        self.assertNotIn("CHEATING", "\n".join(self.member_logs["M3"].lines))


class SecureCheatTests(CheatTestCase):
    def test_the_cheaters_proof_fails_and_honest_members_still_open(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertTrue(self.send(1))
        self.assertFalse(self.send(3, cheat=True))
        self.assertEqual(len(self.lines("d=%s proof FAILED" % format(self.true_d(3) * G % P,
                                                                       "x")[:8])), 1)
        self.assertEqual(self.stored(), [1])
        self.assertTrue(self.send(2))
        self.assertTrue(self.send(4))
        self.assertEqual(self.stored(), [1, 2, 4])
        self.assertEqual(len(self.lines("vault opened")), 1)


class CheatOptionTests(unittest.TestCase):
    def run_main(self, *argv):
        with mock.patch("sys.argv", ["member", *argv]), mock.patch("sys.stderr"):
            member.main()

    def test_cheat_names_the_member_and_is_off_by_default(self):
        parser = member.build_parser()
        self.assertEqual(parser.parse_args(["--name", "M4", "--cheat", "M4"]).cheat, "M4")
        self.assertIsNone(parser.parse_args(["--name", "M4"]).cheat)

    def test_cheat_for_another_member_is_refused(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_main("--name", "M2", "--cheat", "M3", "--send-share")
        self.assertEqual(caught.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
