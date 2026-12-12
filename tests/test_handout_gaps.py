"""Gaps between the program and the handouts that manual testing found."""
import socket
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

from treasury import certificates, founder, framing, mallory, member, server
from treasury.channel import SecureChannel, generate_p256_keypair, public_key_to_hex
from treasury.config import G, GROUP, P, Q, program_dir
from treasury.encoding import to_hex
from treasury.login import register_login_secret
from treasury.server import Server
from treasury.voting import sign_ballot

from tests.test_founder import InTempRuntime
from tests.test_server import Log, ServerTestCase
from tests.test_server_opening import OpeningTestCase


class RegistrationSurvivesRestartTests(ServerTestCase):
    """M1 step 4: "The server keeps the first X_M registered for each name." """

    def restart(self, path):
        self.server.close()
        self.server = Server(self.server.identity, self.log, "127.0.0.1", 0, registrations=path)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.close)

    def test_a_new_key_is_refused_after_a_restart(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "registered.json"
        x1, X1 = register_login_secret("M1", P, Q, G)
        x2, X2 = register_login_secret("M1", P, Q, G)
        identity = self.identity()
        self.restart(path)
        self.assertTrue(self.connect(identity).register(X1))
        self.restart(path)
        peer = self.connect(identity)
        self.assertFalse(peer.register(X2))
        self.assertTrue(peer.login_interactive(x1))
        self.assertFalse(peer.login_interactive(x2))

    def test_an_unreadable_file_stops_the_server_instead_of_forgetting(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "registered.json"
        for text in ("not json", "[]", '{"M1": 4}', '{"M1": "1"}'):
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(ValueError, msg=text):
                server.ServerState(path)


class BadShareIsNotAcceptedTests(OpeningTestCase):
    def bad_share(self):
        self.setup_treasury()
        peer = self.logged_in_member("M3")
        self.assertTrue(self.open(peer)["ok"])
        body = self.answer_body(3)
        body["d"] = to_hex(int(body["d"], 16) * G % P)
        ledger = list(self.server.state.ledger)
        del self.log.lines[:]
        reply = peer.ask(self.signed(peer, "decryption-share", body))
        return ledger, body, reply

    def test_not_logged_as_accepted_and_not_in_the_ledger(self):
        ledger, body, _ = self.bad_share()
        self.assertEqual(self.server.state.ledger, ledger)
        self.assertNotIn("ACCEPTED", self.log_text())
        self.assertIn(f"decryption share from M3: d={body['d'][:8]} proof FAILED, rejected",
                      self.log_text())

    def test_the_reply_says_why(self):
        _, _, reply = self.bad_share()
        self.assertEqual(reply, {"op": "request-result", "ok": False, "reason": "proof failed"})

    def test_member_prints_only_a_safe_reason(self):
        self.assertEqual(member.rejection_reason({"reason": "proof failed"}), "proof failed")
        for reply in ({}, {"reason": 4}, {"reason": "a\nfake line"}, {"reason": ""}):
            self.assertEqual(member.rejection_reason(reply), "the server gave no reason")


class BadBallotIsNotAcceptedTests(OpeningTestCase):
    def open_vote(self):
        self.setup_treasury()
        peer = self.logged_in_member("M3")
        self.assertTrue(peer.ask(self.signed(peer, "spend", {"amount": 5, "reason": "x"}))["ok"])
        return peer, self.server.state.vote.number

    def ballot(self, peer, number):
        c1, c2 = to_hex(pow(G, 7, P)), to_hex(pow(G, 9, P))
        sig = sign_ballot(peer.identity.private_key, GROUP, "M3", number, c1, c2)
        return {"vote": number, "c1": c1, "c2": c2, "ballot_sig": sig}

    def test_a_changed_ballot_is_not_logged_as_accepted_or_put_in_the_ledger(self):
        peer, number = self.open_vote()
        body = self.ballot(peer, number)
        body["c2"] = to_hex(pow(G, 10, P))   # no longer what was signed
        ledger = list(self.server.state.ledger)
        del self.log.lines[:]
        reply = peer.ask(self.signed(peer, "ballot", body))
        self.assertEqual(reply, {"op": "request-result", "ok": False,
                                 "reason": "signature FAILED"})
        self.assertEqual(self.server.state.ledger, ledger)
        self.assertNotIn("ACCEPTED", self.log_text())
        self.assertIn("ballot from M3: ", self.log_text())
        self.assertIn("-> signature FAILED, rejected", self.log_text())

    def test_a_good_ballot_is_in_the_ledger_and_a_second_one_is_not(self):
        peer, number = self.open_vote()
        self.assertTrue(peer.ask(self.signed(peer, "ballot", self.ballot(peer, number)))["ok"])
        self.assertEqual(self.server.state.ledger[-1]["op"], "ballot")
        ledger = list(self.server.state.ledger)
        self.assertFalse(peer.ask(self.signed(peer, "ballot", self.ballot(peer, number)))["ok"])
        self.assertEqual(self.server.state.ledger, ledger)


class WhichRequestCheckFailedTests(ServerTestCase):
    def logged_in(self):
        peer = self.connect(self.identity())
        x_M, X_M = register_login_secret("M1", P, Q, G)
        self.assertTrue(peer.register(X_M))
        self.assertTrue(peer.login_interactive(x_M))
        return peer

    def test_seq(self):
        peer = self.logged_in()
        request = peer.request(7)
        self.assertTrue(peer.ask(request)["ok"])
        self.assertFalse(peer.ask(request)["ok"])
        self.assertIn("REJECTED (seq check failed: seq=7 is not larger than the last "
                      "accepted seq=7)", self.log_text())

    def test_signature(self):
        peer = self.logged_in()
        request = peer.request(1, key=certificates.generate_private_key())
        self.assertFalse(peer.ask(request)["ok"])
        self.assertRegex(self.log_text(), r"REJECTED \(signature check failed: sig=[0-9a-f]{8} "
                                          r"does not match signed bytes hash=[0-9a-f]{8}\)")


class MemberLogsItsOwnCertificateGroupTests(ServerTestCase):
    def test_group_in_the_log_is_the_one_sent(self):
        identity = self.identity()
        identity.certificate["group"] = "1-2-3"
        log = Log()
        with self.assertRaises((member.HandshakeError, OSError)):
            with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as sock:
                member.do_handshake(sock, identity, log)
        self.assertIn("sent certificate (group 1-2-3)", log.lines[0])
        self.assertNotIn(GROUP, log.lines[0])


class MemberHangsUpTests(ServerTestCase):
    def test_log_says_the_member_closed_the_connection(self):
        identity = self.identity()
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as sock:
            X = public_key_to_hex(generate_p256_keypair().public_key())
            framing.send_json(sock, {"cert": identity.certificate, "X": X})
            self.assertIsNotNone(framing.recv_json(sock))
        deadline = time.monotonic() + 5
        while "REFUSED" not in self.log_text() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertIn("M1: the member closed the connection before sending its signature",
                      self.log_text())


class VaultSecretIsNotLoggedTests(OpeningTestCase):
    def test_m_is_not_in_the_log(self):
        self.setup_treasury(t=1, n=1)
        peer = self.logged_in_member("M1")
        self.assertTrue(self.open(peer)["ok"])
        self.assertTrue(self.share(peer, self.answer_body(1))["ok"])
        self.assertIn("opening with S=[1]", self.log_text())
        self.assertNotRegex(self.log_text(), r"\bm=")


class SharesWrittenOnlyAfterAcceptTests(InTempRuntime):
    def setup_server(self):
        certificates.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certificates.create_own_key_pair(program_dir(f"M{i}"))
        key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(key, 5, "2099-12-31", Log()))
        identity = server.load_identity(program_dir("server"),
                                        program_dir("server") / "founder.pub")
        running = Server(identity, Log(), "127.0.0.1", 0)
        threading.Thread(target=running.serve_forever, daemon=True).start()
        self.addCleanup(running.close)
        return key, running

    def share_files(self):
        paths = [program_dir(f"M{i}") / founder.SHARE_FILE for i in range(1, 6)]
        return [path.read_text() for path in paths if path.exists()]

    def test_server_down_writes_nothing(self):
        key = founder.founder_key_pair(Log())
        with mock.patch.object(founder.socket, "create_connection",
                               side_effect=ConnectionRefusedError):
            with self.assertRaises(ConnectionRefusedError):
                founder.run_vault_setup(key, 3, 5, "127.0.0.1", 1, b"x", Log())
        self.assertEqual(self.share_files(), [])

    def test_a_rejected_second_setup_keeps_the_first_shares(self):
        key, running = self.setup_server()
        founder.run_vault_setup(key, 3, 5, "127.0.0.1", running.port, b"x", Log())
        first = self.share_files()
        self.assertEqual(len(first), 5)
        with self.assertRaises(RuntimeError):
            founder.run_vault_setup(key, 3, 5, "127.0.0.1", running.port, b"x", Log())
        self.assertEqual(self.share_files(), first)

    def test_erase_line_names_the_coefficients_that_exist(self):
        key, running = self.setup_server()
        for t, names in ((1, "(s, u, r)"), (2, "(s, a_1, u, r)"), (3, "(s, a_1..a_2, u, r)")):
            running.state.commitments = running.state.vault = None
            log = Log()
            founder.run_vault_setup(key, t, 5, "127.0.0.1", running.port, b"x", log)
            self.assertIn(f"erased setup secrets {names}", "\n".join(log.lines))


class MalloryLogTests(unittest.TestCase):
    def test_replayed_frame_is_named_by_its_counter(self):
        key_a, key_b = bytes(32), bytes([1]) * 32
        member_side = SecureChannel(send_key=key_a, receive_key=key_b)
        source, sender = socket.socketpair()
        destination, receiver = socket.socketpair()
        for sock in (source, sender, destination, receiver):
            self.addCleanup(sock.close)
        framing.send_bytes(sender, member_side.encrypt(b'{"op":"x"}'))
        sender.shutdown(socket.SHUT_WR)
        log = mock.Mock()
        with mock.patch.object(mallory, "LOG", log):
            mallory.relay(source, SecureChannel(send_key=key_b, receive_key=key_a),
                          destination, SecureChannel(send_key=key_a, receive_key=key_b),
                          "M1 -> Mallory -> server", threading.Event(), None, None, 1)
        message, *args = log.warning.call_args.args
        self.assertIn("counter 0", message % tuple(args))

    def test_no_error_line_for_a_socket_mallory_closed_herself(self):
        stop = threading.Event()

        class ClosedByTheOtherThread:
            def recv(self, count):
                stop.set()
                raise OSError(10038, "not a socket")

        log = mock.Mock()
        with mock.patch.object(mallory, "LOG", log):
            mallory.relay(ClosedByTheOtherThread(), None, None, None, "x", stop, None, None)
        log.info.assert_not_called()


if __name__ == "__main__":
    unittest.main()
