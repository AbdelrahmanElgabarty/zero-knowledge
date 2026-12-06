"""M2-21: a member that agrees sends d_i = c_1^(s_i) mod p with a proof of its share.

Runs against the real server (treasury.server) over real sockets: the founder's
commitments and vault are uploaded, a member asks to open, and members answer
with make_dec_share (M2-05). The server checks every proof (M2-17).
"""
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates, member
from treasury.config import G, GROUP, P, Q
from treasury.encoding import canonical_json, sha256, to_hex

from tests.test_server import Log
from tests.test_server_opening import OpeningTestCase

SHARE_KEYS = {"d", "T1", "T2", "z"}


class SendShareTestCase(OpeningTestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.member_logs = {}

    def client(self, name):
        log = self.member_logs.setdefault(name, Log())
        store = member.MemberStore(Path(self.tmp.name) / name, name)
        c = member.MemberClient(self.identity(name), store, "127.0.0.1", self.server.port, log)
        c.connect()
        self.addCleanup(c.close)
        if not store.registered:
            self.assertTrue(c.register())
        self.assertTrue(c.login_interactive())
        return c

    def text(self, name):
        return "\n".join(self.member_logs[name].lines)

    def member_share(self, i):
        return member.Share(i, self.shares[i - 1])

    def start_opening(self, by="M1"):
        self.assertTrue(self.client(by).request_opening())

    def sent_shares(self):
        return [entry for entry in self.server.state.ledger if entry["op"] == "decryption-share"]


class SendShareTests(SendShareTestCase):
    def test_three_members_send_shares_the_server_accepts(self):
        self.setup_treasury()
        self.start_opening()
        for i in (1, 3, 5):
            self.assertTrue(self.client(f"M{i}").send_decryption_share(self.member_share(i)))
        self.assertEqual(self.stored(), [1, 3, 5])
        opening = self.server.state.current_opening()
        for i in (1, 3, 5):
            self.assertEqual(opening.shares[i].d, pow(self.c1, self.shares[i - 1], P))

    def test_body_is_d_T1_T2_z_in_lowercase_hex_without_e(self):
        self.setup_treasury()
        self.start_opening()
        self.client("M2").send_decryption_share(self.member_share(2))
        [entry] = self.sent_shares()
        self.assertEqual(set(entry["body"]), SHARE_KEYS)
        for value in entry["body"].values():
            self.assertEqual(value, format(int(value, 16), "x"))
        self.assertEqual(entry["body"]["d"], to_hex(pow(self.c1, self.shares[1], P)))

    def test_log_line_shows_the_values(self):
        self.setup_treasury()
        self.start_opening()
        self.client("M3").send_decryption_share(self.member_share(3))
        line = [l for l in self.member_logs["M3"].lines if l.startswith("decryption share M3:")][0]
        self.assertRegex(line, r"c1=\w{8} h_3=\w{8} d=\w{8} T1=\w{8} T2=\w{8} z=\w{1,8} -> ACCEPTED")
        self.assertIn(f"c1={to_hex(self.c1)[:8]}", line)
        self.assertIn("vault M3: received c1=", self.text("M3"))

    def test_other_t_and_n(self):
        self.setup_treasury(t=2, n=4)
        self.start_opening("M4")
        for i in (2, 4):
            self.assertTrue(self.client(f"M{i}").send_decryption_share(self.member_share(i)))
        self.assertEqual(self.stored(), [2, 4])


class RefusedShareTests(SendShareTestCase):
    def test_without_an_opening_the_server_refuses(self):
        self.setup_treasury()
        self.assertFalse(self.client("M1").send_decryption_share(self.member_share(1)))
        self.assertIsNone(self.stored())
        self.assertIn("-> REJECTED", self.text("M1"))

    def test_a_second_share_from_the_same_member_is_refused(self):
        self.setup_treasury()
        self.start_opening()
        c = self.client("M2")
        self.assertTrue(c.send_decryption_share(self.member_share(2)))
        self.assertFalse(c.send_decryption_share(self.member_share(2)))
        self.assertEqual(self.stored(), [2])

    def test_a_wrong_share_complains_and_sends_nothing(self):
        self.setup_treasury()
        self.start_opening()
        c = self.client("M4")
        self.assertFalse(c.send_decryption_share(member.Share(4, (self.shares[3] + 1) % Q)))
        self.assertEqual(self.sent_shares(), [])
        self.assertTrue(c.store.refuses_openings)
        self.assertIn("complaint", [e["op"] for e in self.server.state.ledger])

    def test_a_refusing_member_sends_nothing_at_all(self):
        self.setup_treasury()
        self.start_opening()
        c = self.client("M5")
        c.store.refuse_openings()
        ledger_before = len(self.server.state.ledger)
        self.assertFalse(c.send_decryption_share(self.member_share(5)))
        self.assertEqual(len(self.server.state.ledger), ledger_before)
        self.assertIn("decryption share M5: not sent", self.text("M5"))

    def vault_reply(self, key=None, c1=None):
        c1 = to_hex(pow(G, 12345, P)) if c1 is None else c1
        c2, data = to_hex(pow(G, 678, P)), b"vault bytes"
        sig = (key or self.founder).sign(
            canonical_json(["vault", GROUP, c1, c2, sha256(data).hex()]),
            ec.ECDSA(hashes.SHA256())).hex()
        return {"op": "vault", "c1": c1, "c2": c2, "file": data.hex(), "sig": sig}

    def test_vault_not_signed_by_the_founder_is_refused(self):
        self.setup_treasury()
        c = self.client("M1")
        other = certificates.generate_private_key()
        with mock.patch.object(c, "_signed_request", return_value=self.vault_reply(key=other)):
            with self.assertRaisesRegex(member.MemberError, "signature on the vault is INVALID"):
                c.get_vault_c1()

    def test_the_founders_vault_gives_its_c1(self):
        self.setup_treasury()
        c = self.client("M1")
        with mock.patch.object(c, "_signed_request", return_value=self.vault_reply()):
            self.assertEqual(c.get_vault_c1(), pow(G, 12345, P))

    def test_no_vault_yet_is_an_error(self):
        self.upload_commitments()
        with self.assertRaisesRegex(member.MemberError, "has no vault"):
            self.client("M1").get_vault_c1()

    def test_c1_outside_the_group_is_refused_before_the_share_is_used(self):
        self.setup_treasury()
        self.start_opening()
        c = self.client("M1")
        bad_c1 = self.vault_reply(c1=to_hex(P - 1))  # order 2: would leak the parity of s_1
        real = c._signed_request

        def fake(op, body, expected_op):
            return bad_c1 if op == "get-vault" else real(op, body, expected_op)

        with mock.patch.object(c, "_signed_request", side_effect=fake):
            with self.assertRaises(member.MemberError):
                c.send_decryption_share(self.member_share(1))
        self.assertEqual(self.sent_shares(), [])


class CommandLineTests(SendShareTestCase):
    def test_send_share_option(self):
        self.setup_treasury()
        self.start_opening()
        args = member.build_parser().parse_args(["--login", "interactive", "--send-share"])
        self.assertTrue(member.run(self.client("M2"), args, self.member_share(2)))
        self.assertEqual(self.stored(), [2])

    def test_share_is_checked_once_with_both_options(self):
        self.setup_treasury()
        self.start_opening()
        args = member.build_parser().parse_args(
            ["--login", "interactive", "--share-check", "--send-share"])
        self.assertTrue(member.run(self.client("M3"), args, self.member_share(3)))
        ops = [e["op"] for e in self.server.state.ledger if e["name"] == "M3"]
        self.assertEqual(ops, ["get-commitments", "get-vault", "decryption-share"])

    def test_open_and_send_in_one_run(self):
        self.setup_treasury()
        args = member.build_parser().parse_args(["--login", "interactive", "--open", "--send-share"])
        self.assertTrue(member.run(self.client("M1"), args, self.member_share(1)))
        self.assertEqual(self.stored(), [1])

    def test_a_refused_share_makes_the_run_fail(self):
        self.setup_treasury()  # no opening is active, so the server refuses the share
        args = member.build_parser().parse_args(["--login", "interactive", "--send-share"])
        self.assertFalse(member.run(self.client("M1"), args, self.member_share(1)))


if __name__ == "__main__":
    unittest.main()
