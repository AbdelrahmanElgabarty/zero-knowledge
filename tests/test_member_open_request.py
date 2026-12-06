"""M2-20: a member sends a signed request to open the vault.

Runs against the real server (treasury.server) over real sockets, after the
commitments and the vault are uploaded on a founder connection.
"""
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import member
from treasury.config import GROUP, Q
from treasury.encoding import canonical_json
from treasury.requests import request_transcript

from tests.test_server import Log
from tests.test_server_opening import OpeningTestCase


class OpenRequestTestCase(OpeningTestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def client(self, name="M1", login=True):
        self.member_log = Log()
        store = member.MemberStore(Path(self.tmp.name) / name, name)
        c = member.MemberClient(self.identity(name), store, "127.0.0.1", self.server.port,
                                self.member_log)
        c.connect()
        self.addCleanup(c.close)
        if not store.registered:
            self.assertTrue(c.register())
        if login:
            self.assertTrue(c.login_interactive())
        return c

    def member_text(self):
        return "\n".join(self.member_log.lines)

    def opens(self):
        return [entry for entry in self.server.state.ledger if entry["op"] == "open"]


class OpenRequestTests(OpenRequestTestCase):
    def test_signed_open_request_starts_an_opening(self):
        self.setup_treasury()
        c = self.client("M2")
        self.assertTrue(c.request_opening())
        [entry] = self.opens()
        self.assertEqual((entry["name"], entry["group"], entry["body"]), ("M2", GROUP, {}))
        c.identity.private_key.public_key().verify(
            bytes.fromhex(entry["sig"]),
            canonical_json(request_transcript(GROUP, "M2", entry["seq"], "open", {})),
            ec.ECDSA(hashes.SHA256()))
        opening = self.server.state.current_opening()
        self.assertEqual((opening.requester, opening.shares), ("M2", {}))
        self.assertIn("open M2: signed request to open the vault, seq 1 -> ACCEPTED",
                      self.member_text())
        self.assertRegex(self.member_text(), r"request M2 seq 1 open \{\}: sending, sig=\w{8}")
        self.assertEqual(len(self.open_lines()), 1)

    def test_seq_grows_and_a_second_open_replaces_the_first(self):
        self.setup_treasury()
        c = self.client("M1")
        self.assertTrue(c.send_request("spend", {"amount": 5}))
        self.assertTrue(c.request_opening())
        self.assertTrue(c.request_opening())
        self.assertEqual([e["seq"] for e in self.opens()], [2, 3])
        self.assertTrue(any("discarded with 0 shares" in line for line in self.open_lines()))

    def test_without_a_vault_the_server_refuses(self):
        self.upload_commitments()
        c = self.client("M1")
        self.assertFalse(c.request_opening())
        self.assertIsNone(self.server.state.current_opening())
        self.assertIn("-> REJECTED", self.member_text())

    def test_without_login_the_server_refuses(self):
        self.setup_treasury()
        c = self.client("M1", login=False)
        self.assertFalse(c.request_opening())
        self.assertEqual(self.opens(), [])
        self.assertIsNone(self.server.state.current_opening())

    def test_a_member_whose_share_check_failed_sends_nothing(self):
        self.setup_treasury()
        c = self.client("M3")
        c.store.refuse_openings()
        before = c.store._state["seq"]
        self.assertFalse(c.request_opening())
        self.assertEqual(self.opens(), [])
        self.assertEqual(c.store._state["seq"], before)
        self.assertIn("open M3: not sent: M3 refuses to take part", self.member_text())


class CommandLineTests(OpenRequestTestCase):
    def test_open_option(self):
        self.setup_treasury()
        args = member.build_parser().parse_args(["--login", "interactive", "--open"])
        self.assertTrue(member.run(self.client("M1", login=False), args))
        self.assertEqual(len(self.opens()), 1)

    def test_refused_open_makes_the_run_fail(self):
        self.upload_commitments()  # no vault, so the server refuses the open
        args = member.build_parser().parse_args(["--login", "interactive", "--open"])
        self.assertFalse(member.run(self.client("M1", login=False), args))

    def test_no_open_without_the_option(self):
        self.setup_treasury()
        args = member.build_parser().parse_args(["--login", "interactive"])
        self.assertTrue(member.run(self.client("M1", login=False), args))
        self.assertEqual(self.opens(), [])

    def test_failed_share_check_stops_before_the_open(self):
        self.setup_treasury()
        args = member.build_parser().parse_args(["--login", "interactive", "--share-check", "--open"])
        bad = member.Share(4, (self.shares[3] + 1) % Q)
        self.assertFalse(member.run(self.client("M4", login=False), args, bad))
        self.assertEqual(self.opens(), [])
        self.assertEqual([e["op"] for e in self.server.state.ledger], ["get-commitments", "complaint"])

    def test_good_share_check_then_open(self):
        self.setup_treasury()
        args = member.build_parser().parse_args(["--login", "interactive", "--share-check", "--open"])
        good = member.Share(5, self.shares[4])
        self.assertTrue(member.run(self.client("M5", login=False), args, good))
        self.assertEqual([e["op"] for e in self.server.state.ledger], ["get-commitments", "open"])


if __name__ == "__main__":
    unittest.main()
