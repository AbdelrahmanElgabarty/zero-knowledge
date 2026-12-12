"""M2-23: weak mode no-proof (attack A5).

With --weak no-proof a member sends d_i = c_1^(s_i) alone, without T_1, T_2, z,
and the server stores d_i without checking any proof. Without the option the
secure version of M2-17 and M2-21 runs unchanged. Runs against the real server.
"""
import unittest
from pathlib import Path

from treasury import member, server
from treasury.config import G, P
from treasury.encoding import to_hex

from tests.test_member_send_share import SendShareTestCase
from tests.test_server import Log
from tests.test_server_combine import PLAINTEXT, CombineTestCase
from tests.test_server_opening import NOT_OK, OK

NO_PROOF = "no-proof"


def d_only(test, i, d=None):
    """The body a weak member sends: d alone."""
    return {"d": to_hex(pow(test.c1, test.shares[i - 1], P) if d is None else d)}


class WeakServerTests(CombineTestCase):
    weak = NO_PROOF

    def test_d_alone_is_stored_without_a_proof_check_and_the_vault_opens(self):
        self.setup_treasury()
        peers = {i: self.logged_in_member(f"M{i}") for i in (1, 3, 5)}
        self.assertEqual(self.open(peers[1]), OK)
        for i, peer in peers.items():
            self.assertEqual(self.share(peer, d_only(self, i)), OK)
        self.assertEqual(self.stored(), [1, 3, 5])
        self.assertEqual(len(self.lines("NO proof checked (weak no-proof)")), 3)
        self.assertEqual(len(self.lines("-> NO proof checked (weak), stored")), 3)
        self.assertEqual(self.lines("proof OK"), [])
        self.assertIn(f"{len(PLAINTEXT)} bytes", self.opened_lines()[-1])

    def test_a_wrong_d_is_accepted_because_nothing_is_checked(self):
        self.setup_treasury()
        peers = {i: self.logged_in_member(f"M{i}") for i in (1, 2, 3)}
        self.assertEqual(self.open(peers[1]), OK)
        self.assertEqual(self.share(peers[1], d_only(self, 1)), OK)
        self.assertEqual(self.share(peers[2], d_only(self, 2)), OK)
        wrong = pow(self.c1, self.shares[2], P) * G % P   # what A5's cheater sends
        self.assertEqual(self.share(peers[3], d_only(self, 3, wrong)), OK)
        self.assertEqual(self.stored(), [1, 2, 3])
        self.assertEqual(self.opened_lines(), [])
        self.assertEqual(len(self.lines("did NOT open")), 1)
        self.assertEqual(self.lines("proof FAILED"), [])

    def test_the_body_must_be_d_alone(self):
        self.setup_treasury()
        peer = self.logged_in_member("M1")
        self.assertEqual(self.open(peer), OK)
        for body in (self.answer_body(1), {}, {**d_only(self, 1), "z": "1"}):
            self.assertEqual(self.share(peer, body), NOT_OK)
            self.assertIn("REFUSED: the body must have exactly the keys d",
                          self.share_lines()[-1])
        self.assertEqual(self.stored(), [])

    def test_d_must_still_be_canonical_hex_and_a_group_element(self):
        self.setup_treasury()
        peer = self.logged_in_member("M1")
        self.assertEqual(self.open(peer), OK)
        for d, reason in (("04", "not lowercase hex"), ("A", "not lowercase hex"),
                          ("1", "d is not a group element"),
                          (to_hex(P - 1), "d is not a group element")):
            self.assertEqual(self.share(peer, {"d": d}), NOT_OK)
            self.assertIn(reason, self.share_lines()[-1])
        self.assertEqual(self.stored(), [])


class SecureServerTests(CombineTestCase):
    def test_without_the_option_d_alone_is_refused(self):
        self.setup_treasury()
        peer = self.logged_in_member("M1")
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, d_only(self, 1)), NOT_OK)
        self.assertIn("REFUSED: the body must have exactly the keys d, T1, T2, z",
                      self.share_lines()[-1])
        self.assertEqual(self.lines("NO proof checked"), [])

    def test_without_the_option_a_wrong_d_with_a_proof_is_rejected(self):
        self.setup_treasury()
        peer = self.logged_in_member("M3")
        self.assertEqual(self.open(peer), OK)
        body = self.answer_body(3)
        body["d"] = to_hex(int(body["d"], 16) * G % P)
        self.assertEqual(self.share(peer, body), NOT_OK)
        self.assertEqual(len(self.lines("proof FAILED")), 1)
        self.assertEqual(self.stored(), [])


class WeakMemberTestCase(SendShareTestCase):
    setup_treasury = CombineTestCase.setup_treasury
    opened_lines = CombineTestCase.opened_lines

    def weak_client(self, name):
        log = self.member_logs.setdefault(name, Log())
        store = member.MemberStore(Path(self.tmp.name) / name, name)
        c = member.MemberClient(self.identity(name), store, "127.0.0.1", self.server.port,
                                log, NO_PROOF)
        c.connect()
        self.addCleanup(c.close)
        if not store.registered:
            self.assertTrue(c.register())
        self.assertTrue(c.login_interactive())
        return c


class WeakMemberAndWeakServerTests(WeakMemberTestCase):
    weak = NO_PROOF

    def test_three_weak_members_send_d_alone_and_the_vault_opens(self):
        self.setup_treasury()
        self.start_opening("M2")
        for i in (2, 4, 5):
            self.assertTrue(self.weak_client(f"M{i}").send_decryption_share(self.member_share(i)))
        self.assertEqual(self.stored(), [2, 4, 5])
        for entry in self.sent_shares():
            self.assertEqual(set(entry["body"]), {"d"})
        bodies = [entry["body"]["d"] for entry in self.sent_shares()]
        self.assertEqual(bodies, [to_hex(pow(self.c1, self.shares[i - 1], P)) for i in (2, 4, 5)])
        self.assertEqual(len(self.opened_lines()), 1)
        text = self.text("M4")
        self.assertIn("weak no-proof: d=", text)
        self.assertIn("sent WITHOUT a proof (no T1, T2, z)", text)
        self.assertIn("no proof -> ACCEPTED and stored", text)

    def test_the_share_is_still_checked_first(self):
        self.setup_treasury()
        self.start_opening("M1")
        c = self.weak_client("M2")
        self.assertFalse(c.send_decryption_share(member.Share(2, self.shares[1] + 1)))
        self.assertTrue(c.store.refuses_openings)
        self.assertEqual(self.sent_shares(), [])
        self.assertFalse(c.send_decryption_share(self.member_share(2)))
        self.assertEqual(self.sent_shares(), [])

    def test_a_secure_member_is_refused_by_a_weak_server(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertFalse(self.client("M1").send_decryption_share(self.member_share(1)))
        self.assertEqual(self.stored(), [])


class WeakMemberAndSecureServerTests(WeakMemberTestCase):
    def test_the_secure_server_refuses_a_share_without_proof(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertFalse(self.weak_client("M3").send_decryption_share(self.member_share(3)))
        self.assertEqual(self.stored(), [])
        self.assertIn("REJECTED (no opening active, already sent, or the server wants a proof)",
                      self.text("M3"))

    def test_a_secure_member_still_sends_the_proof(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertTrue(self.client("M1").send_decryption_share(self.member_share(1)))
        [entry] = self.sent_shares()
        self.assertEqual(set(entry["body"]), {"d", "T1", "T2", "z"})
        self.assertNotIn("WITHOUT a proof", self.text("M1"))


class OptionTests(unittest.TestCase):
    def test_no_proof_acts_in_both_programs(self):
        self.assertIn(NO_PROOF, member.MEMBER_WEAKNESSES)
        self.assertIn(NO_PROOF, server.SERVER_WEAKNESSES)
        args = member.build_parser().parse_args(["--name", "M3", "--weak", NO_PROOF])
        self.assertEqual(args.weak, NO_PROOF)
        self.assertIsNone(member.build_parser().parse_args(["--name", "M3"]).weak)


if __name__ == "__main__":
    unittest.main()
