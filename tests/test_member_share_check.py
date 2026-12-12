"""M2-19: the member checks its share against the founder's commitments; on a
failure it sends a signed complaint and refuses to take part in any opening.

Runs against the real server (treasury.server) over real sockets, with
commitments uploaded on a founder connection as the founder does.
"""
import json
import os
import re
import secrets
import socket
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates, founder, member
from treasury.config import G, GROUP, P, Q, program_dir
from treasury.encoding import canonical_json, short, to_hex
from treasury.sharing import evaluate_polynomial, make_commitments, make_shares

from tests.test_server import Log
from tests.test_server_commitments import ACCEPTED, CommitmentTestCase


class ShareCheckTestCase(CommitmentTestCase):
    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def deal(self, t=3, n=5):
        """Founder: random polynomial, upload its commitments; return the shares."""
        coefficients, shares = make_shares(secrets.randbelow(Q), t, n, Q)
        C = [to_hex(c) for c in make_commitments(coefficients)]
        self.assertEqual(self.founder_connection().ask(self.upload(C=C, t=t, n=n)), ACCEPTED)
        return shares

    def client(self, name="M1"):
        """A registered, logged-in MemberClient on the real server."""
        self.member_log = Log()
        directory = Path(self.tmp.name) / name
        store = member.MemberStore(directory, name)
        c = member.MemberClient(self.identity(name), store, "127.0.0.1", self.server.port,
                                self.member_log)
        c.connect()
        self.addCleanup(c.close)
        if not store.registered:  # the server keeps the first X_M, as run() assumes
            self.assertTrue(c.register())
        self.assertTrue(c.login_interactive())
        return c

    def member_text(self):
        return "\n".join(self.member_log.lines)

    def complaints(self):
        return [entry for entry in self.server.state.ledger if entry["op"] == "complaint"]


class GoodShareTests(ShareCheckTestCase):
    def test_good_share_passes_without_a_complaint(self):
        shares = self.deal()
        c = self.client("M1")
        self.assertTrue(c.check_share(member.Share(1, shares[0])))
        self.assertEqual(self.complaints(), [])
        self.assertFalse(c.store.refuses_openings)

    def test_log_line_shows_g_to_the_share_and_h_i(self):
        shares = self.deal()
        c = self.client("M3")
        c.check_share(member.Share(3, shares[2]))
        g_s = short(pow(G, shares[2], P))  # equals h_3 for an honest founder
        self.assertIn(f"share check M3: g^s_3={g_s} h_3={g_s} (t=3 n=5) g^(s_3) = h_3: OK", self.member_text())
        self.assertRegex(self.member_text(), r"commitments M3: received t=3 n=5 C=\[(\w{8} ?){3}\], "
                                             r"founder signature OK sig=")

    def test_fetch_is_a_signed_request_in_the_ledger(self):
        self.deal()
        c = self.client("M1")
        c.get_commitments()
        self.assertEqual([e["op"] for e in self.server.state.ledger], ["get-commitments"])

    def test_every_member_passes_with_other_t_and_n(self):
        for t, n in ((3, 5), (2, 4), (4, 5)):
            with self.subTest(t=t, n=n):
                self.setUp()
                shares = self.deal(t, n)
                for i in range(1, n + 1):
                    self.assertTrue(self.client(f"M{i}").check_share(member.Share(i, shares[i - 1])))
                self.assertEqual(self.complaints(), [])


class BadShareTests(ShareCheckTestCase):
    def test_wrong_share_sends_a_signed_complaint_and_refuses(self):
        shares = self.deal()
        c = self.client("M4")
        self.assertFalse(c.check_share(member.Share(4, (shares[3] + 1) % Q)))
        [entry] = self.complaints()
        self.assertEqual((entry["name"], entry["body"]), ("M4", {}))
        self.assertIn("received a complaint from member M4", self.log_text())
        self.assertTrue(c.store.refuses_openings)
        self.assertIn("share check M4: g^s_4=", self.member_text())
        self.assertIn(") g^(s_4) = h_4: FAILED", self.member_text())
        self.assertIn("M4 refuses to take part in any opening", self.member_text())

    def test_refusal_is_remembered_in_the_member_state(self):
        shares = self.deal()
        c = self.client("M2")
        c.check_share(member.Share(2, 0 if shares[1] else 1))
        again = member.MemberStore(Path(self.tmp.name) / "M2", "M2")
        self.assertTrue(again.refuses_openings)

    def test_another_members_share_fails(self):
        shares = self.deal()
        self.assertFalse(self.client("M1").check_share(member.Share(1, shares[1])))
        self.assertEqual(len(self.complaints()), 1)

    def test_index_above_n_fails(self):
        # f(5) matches h_5 = C_0 * C_1^5, but with n = 4 there is no member 5.
        coefficients, _ = make_shares(secrets.randbelow(Q), 2, 4, Q)
        C = [to_hex(c) for c in make_commitments(coefficients)]
        self.assertEqual(self.founder_connection().ask(self.upload(C=C, t=2, n=4)), ACCEPTED)
        f5 = evaluate_polynomial(coefficients, 5, Q)
        self.assertFalse(self.client("M5").check_share(member.Share(5, f5)))

    def test_refusal_is_saved_even_if_the_complaint_is_lost(self):
        shares = self.deal()
        c = self.client("M2")
        with mock.patch.object(c, "send_request", side_effect=member.MemberError("lost")):
            with self.assertRaises(member.MemberError):
                c.check_share(member.Share(2, (shares[1] + 1) % Q))
        self.assertTrue(member.MemberStore(Path(self.tmp.name) / "M2", "M2").refuses_openings)


class CommitmentReplyTests(ShareCheckTestCase):
    def test_no_commitments_yet_is_an_error_not_a_complaint(self):
        c = self.client("M1")
        with self.assertRaisesRegex(member.MemberError, "has no commitments"):
            c.check_share(member.Share(1, 5))
        self.assertEqual(self.complaints(), [])
        self.assertFalse(c.store.refuses_openings)

    def reply(self, key=None, t=3, n=5, C=None, sig=None):
        coefficients, _ = make_shares(secrets.randbelow(Q), t, n, Q)
        C = [to_hex(c) for c in make_commitments(coefficients)] if C is None else C
        if sig is None:
            sig = (key or self.founder).sign(canonical_json(["commitments", GROUP, t, n, C]),
                                             ec.ECDSA(hashes.SHA256())).hex()
        return {"op": "commitments", "t": t, "n": n, "C": C, "sig": sig}

    def check_refused(self, reply):
        c = self.client("M1")
        with mock.patch.object(c, "_signed_request", return_value=reply):
            with self.assertRaises(member.MemberError):
                c.check_share(member.Share(1, 5))
        self.assertEqual(self.complaints(), [])
        self.assertFalse(c.store.refuses_openings)

    def test_commitments_not_signed_by_the_founder_are_refused(self):
        other = certificates.generate_private_key()
        self.check_refused(self.reply(key=other))

    def test_changed_commitments_are_refused(self):
        good = self.reply()
        good["C"][1] = to_hex((int(good["C"][1], 16) * G) % P)
        self.check_refused(good)
        good = self.reply()
        good["t"], good["n"] = 3, 4  # the signature covers t and n too
        self.check_refused(good)

    def test_malformed_replies_are_refused_even_when_the_founder_signed_them(self):
        valid = self.reply()
        for change in ({"t": 2}, {"t": "3"}, {"t": True}, {"n": 2}, {"C": valid["C"][:2]},
                       {"C": [c.upper() for c in valid["C"]]}, {"C": ["0" + valid["C"][0]] + valid["C"][1:]},
                       {"C": ["04"] + valid["C"][1:]},  # g itself, but with a leading zero
                       {"C": "x"}, {"C": [valid["C"][0] * 2] + valid["C"][1:]}):
            with self.subTest(change):
                self.setUp()
                fields = {**valid, **change}
                # Signed by the real founder, so only the format check can refuse it.
                fields["sig"] = self.founder.sign(
                    canonical_json(["commitments", GROUP, fields["t"], fields["n"], fields["C"]]),
                    ec.ECDSA(hashes.SHA256())).hex()
                self.check_refused(fields)
        self.setUp()
        self.check_refused({**valid, "sig": 5})


class ShareFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "share.json"

    def write(self, **fields):
        value = {"group": GROUP, "index": 2, "name": "M2", "share": "abc123", **fields}
        self.path.write_text(json.dumps(value), encoding="utf-8")

    def test_reads_the_founders_format(self):
        self.write()
        self.assertEqual(member.load_share(self.path, "M2"), member.Share(2, 0xabc123))

    def test_only_this_members_own_share(self):
        for fields, name in (({}, "M3"), ({"index": 3}, "M2"), ({"name": "M3"}, "M2"),
                             ({"group": "1-2"}, "M2"), ({"share": "ABC"}, "M2"),
                             ({"share": 5}, "M2"), ({"index": "2"}, "M2")):
            with self.subTest(fields=fields, name=name):
                self.write(**fields)
                with self.assertRaises(ValueError):
                    member.load_share(self.path, name)


class WithTheRealFounder(ShareCheckTestCase):
    """founder.py writes the share files and uploads the commitments itself."""

    def setUp(self):
        super().setUp()
        old = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, old)

    def test_founder_shares_pass_and_a_changed_file_complains(self):
        founder_key = self.founder
        coefficients = founder.distribute_shares(3, 5, Log())
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as sock:
            founder.upload_commitments(sock, founder_key, 3, 5, coefficients, Log())
        for i in range(1, 6):
            share = member.load_share(program_dir(f"M{i}") / founder.SHARE_FILE, f"M{i}")
            self.assertTrue(self.client(f"M{i}").check_share(share), f"M{i}")
        path = program_dir("M4") / founder.SHARE_FILE
        value = json.loads(path.read_text(encoding="utf-8"))
        value["share"] = format((int(value["share"], 16) + 1) % Q, "x")
        path.write_text(json.dumps(value), encoding="utf-8")
        self.assertFalse(self.client("M4").check_share(member.load_share(path, "M4")))
        self.assertEqual([e["name"] for e in self.complaints()], ["M4"])


class CommandLineTests(ShareCheckTestCase):
    def test_run_with_share_check(self):
        shares = self.deal()
        args = member.build_parser().parse_args(["--login", "interactive", "--share-check"])
        c = self.client("M1")
        self.assertTrue(member.run(c, args, member.Share(1, shares[0])))
        self.assertFalse(member.run(c, args, member.Share(1, (shares[0] + 1) % Q)))
        self.assertEqual(len(self.complaints()), 1)

    def test_run_without_share_check_does_not_fetch(self):
        self.deal()
        args = member.build_parser().parse_args(["--login", "interactive"])
        self.assertTrue(member.run(self.client("M1"), args))
        self.assertNotIn("get-commitments", [e["op"] for e in self.server.state.ledger])


if __name__ == "__main__":
    unittest.main()
