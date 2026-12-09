"""Milestone 3 (M3-2): member ballot encryption, signing, CLI, and live-server acceptance."""
import os
import pathlib
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from treasury import certificates as certs, founder, member, server, voting
from treasury.config import G, GROUP, P, Q, program_dir
from treasury.encoding import is_valid_element
from treasury.voting import encrypt_vote, sign_ballot, verify_ballot

REPO = pathlib.Path(__file__).resolve().parents[1]


class Log:
    def __init__(self):
        self.lines = []

    def info(self, message, *args):
        self.lines.append(message % args if args else message)

    warning = error = info

    def text(self):
        return "\n".join(self.lines)


class EncryptVoteTests(unittest.TestCase):
    def setUp(self):
        self.s = 1 + secrets.randbelow(Q - 1)
        self.h = pow(G, self.s, P)

    def decrypt(self, c1: int, c2: int) -> int:
        """Recover g^v = c2 * (c1^s)^(-1) mod p using the test secret key s."""
        return (c2 * pow(pow(c1, self.s, P), -1, P)) % P

    def test_v0_and_v1_decrypt_correctly_with_test_key(self):
        c1_no, c2_no = encrypt_vote(0, self.h, P, Q, G)
        c1_yes, c2_yes = encrypt_vote(1, self.h, P, Q, G)
        for u in (c1_no, c2_no, c1_yes, c2_yes):
            self.assertTrue(is_valid_element(u))
        self.assertEqual(self.decrypt(c1_no, c2_no), pow(G, 0, P))
        self.assertEqual(self.decrypt(c1_yes, c2_yes), pow(G, 1, P))

        # Multiplying ballots adds the votes in the exponent: 1 + 0 + 1 = 2
        c1_yes2, c2_yes2 = encrypt_vote(1, self.h, P, Q, G)
        C1 = (c1_yes * c1_no * c1_yes2) % P
        C2 = (c2_yes * c2_no * c2_yes2) % P
        self.assertEqual(self.decrypt(C1, C2), pow(G, 2, P))

    def test_same_vote_twice_gives_different_ciphertexts(self):
        for v in (0, 1):
            a = encrypt_vote(v, self.h, P, Q, G)
            b = encrypt_vote(v, self.h, P, Q, G)
            self.assertNotEqual(a[0], b[0])
            self.assertNotEqual(a[1], b[1])

    def test_refuses_other_values_of_v_and_bad_public_key(self):
        for bad_v in (-1, 2, 5, 100, True, False, "1", "yes", None):
            with self.assertRaises(ValueError, msg=f"accepted bad vote {bad_v!r}"):
                encrypt_vote(bad_v, self.h, P, Q, G)
        for bad_h in (0, 1, P, P - 1, -5, "abc"):
            with self.assertRaises(ValueError, msg=f"accepted bad public key {bad_h!r}"):
                encrypt_vote(1, bad_h, P, Q, G)

    def test_sign_ballot_verifies_and_rejects_changes(self):
        key = certs.generate_private_key()
        c1, c2 = encrypt_vote(1, self.h, P, Q, G)
        c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
        sig = sign_ballot(key, GROUP, "M1", 42, c1_hex, c2_hex)
        self.assertTrue(verify_ballot(key.public_key(), GROUP, "M1", 42, c1_hex, c2_hex, sig))
        self.assertFalse(verify_ballot(key.public_key(), GROUP, "M2", 42, c1_hex, c2_hex, sig))
        self.assertFalse(verify_ballot(key.public_key(), GROUP, "M1", 43, c1_hex, c2_hex, sig))


class LiveServerBallotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        old = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, old)

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", Log()))

        self.server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        self.srv = server.Server(srv_identity, self.server_log, "127.0.0.1", 0)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.close)

        founder.run_vault_setup(
            founder_key, 3, 5, "127.0.0.1", self.srv.port, b"vault-data", Log())

    def _run_member(self, *args):
        env = dict(os.environ, PYTHONPATH=str(REPO))
        return subprocess.run(
            [sys.executable, "-m", "treasury.member", "--port", str(self.srv.port), *args],
            env=env, capture_output=True, text=True, timeout=120,
        )

    def test_spend_and_ballots_accepted_by_m3_server_with_no_vote_in_logs(self):
        # M1 opens a vote with a signed spending request
        res_spend = self._run_member(
            "--name", "M1", "--login", "interactive", "--spend", "50", "--reason", "pizza")
        self.assertEqual(res_spend.returncode, 0, res_spend.stderr)
        self.assertIsNotNone(self.srv.state.vote)
        vote_number = self.srv.state.vote.number

        # M1 votes yes, M2 votes no via the CLI
        res_m1 = self._run_member(
            "--name", "M1", "--login", "interactive", "--vote", str(vote_number), "--choice", "yes")
        self.assertEqual(res_m1.returncode, 0, res_m1.stderr)
        res_m2 = self._run_member(
            "--name", "M2", "--login", "interactive", "--vote", str(vote_number), "--choice", "no")
        self.assertEqual(res_m2.returncode, 0, res_m2.stderr)

        self.assertEqual(set(self.srv.state.vote.ballots), {"M1", "M2"})
        self.assertIn("ACCEPTED", res_m1.stderr)
        self.assertIn("ACCEPTED", res_m2.stderr)

        # Second ballot from M1 is rejected by the server
        res_dup = self._run_member(
            "--name", "M1", "--login", "interactive", "--vote", str(vote_number), "--choice", "no")
        self.assertNotEqual(res_dup.returncode, 0)

                # Neither member logs nor server voting logs reveal any vote choice ('yes'/'no')
        server_voting_log = "\n".join(
            line for line in self.server_log.lines
            if "founder upload" not in line
        )
        for label, text in [
            ("server.log", server_voting_log),
            ("M1.log", (pathlib.Path("runtime/logs/M1.log")).read_text(encoding="utf-8")),
            ("M2.log", (pathlib.Path("runtime/logs/M2.log")).read_text(encoding="utf-8")),
        ]:
            self.assertIsNone(
                re.search(r"\b(yes|no)\b", text, re.IGNORECASE),
                f"vote choice leaked into {label}: {text}",
            )

    def test_randomness_r_is_never_logged(self):
        # Open a vote first
        res_spend = self._run_member(
            "--name", "M1", "--login", "interactive", "--spend", "25", "--reason", "snacks")
        self.assertEqual(res_spend.returncode, 0, res_spend.stderr)
        vote_number = self.srv.state.vote.number

        captured_r = []
        real_randbelow = voting.secrets.randbelow

        def spy_randbelow(upper):
            val = real_randbelow(upper)
            captured_r.append(format(val + 1, "x"))
            return val

        directory = program_dir("M1")
        identity = member.load_identity(
            "M1", directory / "private_key.pem", directory / "cert.json", directory / "founder.pub")
        store = member.MemberStore(directory, "M1")
        log = Log()
        with member.MemberClient(identity, store, "127.0.0.1", self.srv.port, log) as client:
            self.assertTrue(client.login_interactive())
            with mock.patch.object(voting.secrets, "randbelow", side_effect=spy_randbelow):
                self.assertTrue(client.cast_ballot(vote_number, "yes"))

        self.assertEqual(len(captured_r), 1)
        self.assertNotIn(captured_r[0], log.text())
        self.assertNotIn(captured_r[0], self.server_log.text())

    def test_cli_refuses_invalid_or_incomplete_vote_flags(self):
        for bad_args in [
            ("--name", "M1", "--vote", "123", "--choice", "maybe"),
            ("--name", "M1", "--vote", "123", "--choice", "5"),
            ("--name", "M1", "--vote", "123"),
            ("--name", "M1", "--choice", "yes"),
        ]:
            res = self._run_member(*bad_args)
            self.assertNotEqual(res.returncode, 0, f"CLI accepted {bad_args}")


if __name__ == "__main__":
    unittest.main()