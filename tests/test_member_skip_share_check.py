"""M2-28: weak mode no-share-check (attack A6). Members skip the share check.

With --weak no-share-check the member does not call verify_share, so a bad share
goes unnoticed: no complaint, no refusal. Without the option the check of M2-19
runs and a bad share is caught. Runs against the real server.
"""
import unittest
from pathlib import Path
from unittest import mock

from treasury import member
from treasury.config import P, Q
from treasury.sharing import verification_key

from tests.test_member_send_share import SendShareTestCase
from tests.test_server import Log

NO_SHARE_CHECK = "no-share-check"


class SkipCheckTestCase(SendShareTestCase):
    def weak_client(self, name):
        log = self.member_logs.setdefault(name, Log())
        store = member.MemberStore(Path(self.tmp.name) / name, name)
        c = member.MemberClient(self.identity(name), store, "127.0.0.1", self.server.port,
                                log, NO_SHARE_CHECK)
        c.connect()
        self.addCleanup(c.close)
        if not store.registered:
            self.assertTrue(c.register())
        self.assertTrue(c.login_interactive())
        return c

    def bad_share(self, i):
        return member.Share(i, (self.shares[i - 1] + 1) % Q)   # what M2-44 gives M4

    def complaints(self):
        return [entry for entry in self.server.state.ledger if entry["op"] == "complaint"]


class WeakSkipTests(SkipCheckTestCase):
    def test_a_bad_share_is_not_noticed(self):
        self.setup_treasury()
        c = self.weak_client("M4")
        self.assertTrue(c.check_share(self.bad_share(4)))
        self.assertFalse(c.store.refuses_openings)
        self.assertEqual(self.complaints(), [])
        text = self.text("M4")
        self.assertIn("share check M4: SKIPPED (weak no-share-check): s_4 is used without "
                      "comparing g^s_4 with h_4=", text)
        self.assertIn("(t=3 n=5)", text)
        self.assertNotIn("FAILED", text)
        self.assertNotIn("g^(s_4) = h_4: OK", text)

    def test_verify_share_is_not_called(self):
        self.setup_treasury()
        c = self.weak_client("M4")
        with mock.patch.object(member, "verify_share", side_effect=AssertionError("called")):
            self.assertTrue(c.check_share(self.bad_share(4)))
            self.assertTrue(c.check_share(self.member_share(4)))

    def test_h_i_is_still_known_for_the_proof(self):
        self.setup_treasury()
        c = self.weak_client("M2")
        c.check_share(self.member_share(2))
        self.assertEqual(c.h_i, verification_key(2, self.C, P, Q))

    def test_a_good_share_is_still_sent_and_accepted(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertTrue(self.weak_client("M2").send_decryption_share(self.member_share(2)))
        self.assertEqual(self.stored(), [2])

    def test_the_bad_share_goes_into_the_opening_and_its_proof_fails(self):
        self.setup_treasury()
        self.start_opening("M1")
        c = self.weak_client("M4")
        self.assertFalse(c.send_decryption_share(self.bad_share(4)))   # sent, then rejected
        self.assertFalse(c.store.refuses_openings)
        self.assertEqual(self.complaints(), [])
        self.assertEqual(self.sent_shares(), [])   # a rejected share is not in the ledger
        d = format(pow(self.c1, self.bad_share(4).value, P), "x")[:8]
        self.assertEqual(self.lines("proof FAILED"),
                         [f"decryption share from M4: d={d} proof FAILED, rejected; g^z = T1*h_i^e and c1^z = T2*d^e: FAILED"])
        self.assertEqual(self.stored(), [])


class SecureCheckTests(SkipCheckTestCase):
    def test_without_the_option_the_bad_share_is_caught(self):
        self.setup_treasury()
        c = self.client("M4")
        self.assertFalse(c.check_share(self.bad_share(4)))
        self.assertTrue(c.store.refuses_openings)
        self.assertEqual(len(self.complaints()), 1)
        self.assertIn("(t=3 n=5) g^(s_4) = h_4: FAILED", self.text("M4"))
        self.assertNotIn("SKIPPED", self.text("M4"))

    def test_without_the_option_a_good_share_passes_the_check(self):
        self.setup_treasury()
        c = self.client("M4")
        self.assertTrue(c.check_share(self.member_share(4)))
        self.assertIn("(t=3 n=5) g^(s_4) = h_4: OK", self.text("M4"))


class OptionTests(unittest.TestCase):
    def test_no_share_check_acts_in_member_py(self):
        self.assertIn(NO_SHARE_CHECK, member.MEMBER_WEAKNESSES)
        args = member.build_parser().parse_args(["--name", "M4", "--weak", NO_SHARE_CHECK])
        self.assertEqual(args.weak, NO_SHARE_CHECK)


if __name__ == "__main__":
    unittest.main()
