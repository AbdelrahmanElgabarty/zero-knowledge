"""M2-30: attack A6, secure side. M4's share check fails at setup and its complaint is logged.

The real founder phase 2 gives M4 a bad share (founder --weak no-share-check,
M2-44); the server and the members run without --weak. M4's check
g^(s_4) = h_4 (sharing.verify_share, called from MemberClient.check_share)
fails, M4 sends a signed complaint and refuses to take part, and the server
logs the complaint. The other members' shares are good and they still open
the vault. Runs in a temporary folder, so the founder writes runtime/ there.
"""
import os
import tempfile

from treasury import founder, member
from treasury.config import G, P, Q, program_dir
from treasury.sharing import verification_key

from tests.test_member_send_share import SendShareTestCase
from tests.test_server import Log


class A6SecureTests(SendShareTestCase):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        old = os.getcwd()
        os.chdir(folder.name)
        self.addCleanup(os.chdir, old)
        self.founder_log = Log()
        founder.run_vault_setup(self.founder, 3, 5, "127.0.0.1", self.server.port,
                                b"club treasury vault\n", self.founder_log,
                                weak=founder.NO_SHARE_CHECK)
        self.C = [int(c, 16) for c in self.server.state.commitments["C"]]
        self.c1 = int(self.server.state.vault["c1"], 16)

    def own_share(self, i):
        return member.load_share(program_dir(f"M{i}") / founder.SHARE_FILE, f"M{i}")

    def complaints(self):
        return [entry for entry in self.server.state.ledger if entry["op"] == "complaint"]

    def test_m4_check_fails_at_setup_and_the_complaint_is_logged(self):
        s_4 = self.own_share(4).value
        h_4 = verification_key(4, self.C, P, Q)
        self.assertNotEqual(pow(G, s_4, P), h_4)      # the founder really gave a bad share
        c = self.client("M4")
        self.assertFalse(c.check_share(self.own_share(4)))
        g_s, h = format(pow(G, s_4, P), "x")[:8], format(h_4, "x")[:8]
        text = self.text("M4")
        self.assertIn(f"share check M4: g^s_4={g_s} h_4={h} (t=3 n=5) g^(s_4) = h_4: FAILED", text)
        self.assertIn("share check M4 FAILED: complaint sent and accepted; M4 refuses to "
                      "take part in any opening", text)
        [entry] = self.complaints()
        self.assertEqual((entry["name"], entry["body"]), ("M4", {}))
        [line] = self.lines("received a complaint")
        self.assertIn("received a complaint from member M4: M4 reports that its share check "
                      f"failed: h_4={h}", line)
        self.assertTrue(c.store.refuses_openings)

    def test_the_other_members_shares_are_good(self):
        for i in (1, 2, 3, 5):
            self.assertTrue(self.client(f"M{i}").check_share(self.own_share(i)))
            self.assertIn(f"(t=3 n=5) g^(s_{i}) = h_{i}: OK", self.text(f"M{i}"))
        self.assertEqual(self.complaints(), [])

    def test_m4_refuses_and_the_others_still_open_the_vault(self):
        self.assertFalse(self.client("M4").check_share(self.own_share(4)))
        self.assertFalse(self.client("M4").request_opening())
        self.assertFalse(self.client("M4").send_decryption_share(self.own_share(4)))
        self.assertEqual(self.sent_shares(), [])
        self.assertTrue(self.client("M1").request_opening())
        for i in (1, 2, 3):
            self.assertTrue(self.client(f"M{i}").send_decryption_share(self.own_share(i)))
        self.assertEqual(len(self.lines("vault opened")), 1)
        self.assertEqual(len(self.complaints()), 1)

    def test_the_complaint_comes_before_any_opening(self):
        self.client("M4").check_share(self.own_share(4))
        ops = [entry["op"] for entry in self.server.state.ledger]
        self.assertIn("complaint", ops)
        self.assertNotIn("open", ops)
        self.assertNotIn("decryption-share", ops)
