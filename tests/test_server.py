"""The server over real sockets, with real certificates and the real member handshake."""
import json
import re
import socket
import tempfile
import threading
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates, framing, member, server
from treasury.config import G, GROUP, P, Q
from treasury.encoding import canonical_json, short_sig
from treasury.login import (
    make_interactive_commitment, make_interactive_response,
    make_noninteractive_response, register_login_secret,
)
from treasury.requests import request_transcript
from treasury.server import NonceBook, Server, ServerIdentity


class Log:
    def __init__(self):
        self.lines = []

    def info(self, message, *args):
        self.lines.append(message % args if args else message)

    warning = error = info


def issue(founder_key, name, expires="2099-12-31"):
    key = certificates.generate_private_key()
    pem = certificates.public_key_to_pem(key.public_key())
    return key, certificates.create_certificate(founder_key, name, pem, expires).to_dict()


class Peer:
    """A bare member: real handshake, then messages sent and read by hand."""

    def __init__(self, port, identity, weak=None):
        self.identity = identity
        self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            self.channel = member.do_handshake(self.sock, identity, Log(), weak)
        except BaseException:
            self.sock.close()
            raise

    def close(self):
        self.sock.close()

    def send(self, message):
        framing.send_bytes(self.sock, self.channel.encrypt(json.dumps(message).encode()))

    def receive(self):
        frame = framing.recv_bytes(self.sock)
        return None if frame is None else json.loads(self.channel.decrypt(frame))

    def ask(self, message):
        self.send(message)
        return self.receive()

    def closed_by_server(self):
        try:
            return framing.recv_bytes(self.sock) is None
        except (OSError, framing.ProtocolError):
            return True

    def register(self, X_M):
        return self.ask({"op": "register", "X_M": format(X_M, "x")})["ok"]

    def login_interactive(self, x_M):
        k, R = make_interactive_commitment(P, Q, G)
        e = int(self.ask({"op": "login-interactive", "R": format(R, "x")})["e"], 16)
        z = make_interactive_response(x_M, k, e, Q)
        return self.ask({"op": "login-proof", "z": format(z, "x")})["ok"]

    def nonce_proof(self, name, x_M, X_M):
        """Ask for N and return the matching login-noninteractive-proof message."""
        N = int(self.ask({"op": "login-noninteractive-start"})["N"], 16)
        R, z = make_noninteractive_response(name, x_M, X_M, N, P, Q, G)
        return {"op": "login-noninteractive-proof", "R": format(R, "x"), "z": format(z, "x")}

    def request(self, seq, body=None, name=None, key=None):
        body = {"amount": 10} if body is None else body
        name = name or self.identity.name
        key = key or self.identity.private_key
        sig = key.sign(canonical_json(request_transcript(GROUP, name, seq, "spend", body)),
                       ec.ECDSA(hashes.SHA256())).hex()
        return {"op": "spend", "seq": seq, "body": body, "sig": sig}


class ServerTestCase(unittest.TestCase):
    weak = None

    def setUp(self):
        self.founder = certificates.generate_private_key()
        server_key, server_cert = issue(self.founder, "server")
        self.log = Log()
        self.server = Server(ServerIdentity(server_key, server_cert, self.founder.public_key()),
                             self.log, "127.0.0.1", 0, self.weak)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.close)

    def log_text(self):
        return "\n".join(self.log.lines)

    def identity(self, name="M1"):
        key, cert = issue(self.founder, name)
        return member.Identity(name, key, cert, self.founder.public_key())

    def connect(self, identity, weak=None):
        peer = Peer(self.server.port, identity, weak)
        self.addCleanup(peer.close)
        return peer


class MemberClientTests(ServerTestCase):
    """B's real MemberClient against this server."""

    def test_register_and_both_logins_work(self):
        member_log = Log()
        with tempfile.TemporaryDirectory() as directory:
            store = member.MemberStore(Path(directory), "M1")
            client = member.MemberClient(self.identity(), store, "127.0.0.1",
                                         self.server.port, member_log)
            with client:
                self.assertTrue(client.register())
                self.assertTrue(client.login_interactive())
                self.assertTrue(client.login_noninteractive())
        # The server's non-interactive login line shows N, R, e and z, and its e
        # is the e the member computed.
        values = re.search(r"non-interactive\): (N=\w{1,8} R=\w{1,8} e=\w{1,8} z=\w{1,8}): OK",
                           "\n".join(member_log.lines)).group(1)
        self.assertIn(f"M1: login (non-interactive): {values} -> OK", self.log_text())

    def test_second_registration_with_a_new_key_is_refused(self):
        peer = self.connect(self.identity())
        x1, X1 = register_login_secret("M1", P, Q, G)
        x2, X2 = register_login_secret("M1", P, Q, G)
        self.assertTrue(peer.register(X1))
        self.assertFalse(peer.register(X2))
        self.assertTrue(peer.login_interactive(x1))   # the first key still works
        self.assertFalse(peer.login_interactive(x2))  # the second never took


class PlainFrameTests(ServerTestCase):
    def test_secure_server_refuses_plain_frames(self):
        peer = self.connect(self.identity())
        framing.send_json(peer.sock, {"op": "register", "X_M": "4"})
        self.assertTrue(peer.closed_by_server())
        self.assertIn("unexpected counter", self.log_text())


class NoEncryptionTests(ServerTestCase):
    weak = "no-encryption"

    def test_register_login_and_spend_work_in_plain_json(self):
        with tempfile.TemporaryDirectory() as directory:
            store = member.MemberStore(Path(directory), "M1")
            client = member.MemberClient(self.identity(), store, "127.0.0.1", self.server.port,
                                         Log(), member.NO_ENCRYPTION)
            with client:
                self.assertTrue(client.register())
                self.assertTrue(client.login_interactive())
                self.assertTrue(client.login_noninteractive())
                self.assertTrue(client.send_request("spend", {"amount": 5, "reason": "x"}))
        self.assertEqual(self.server.state.ledger[0]["body"], {"amount": 5, "reason": "x"})
        self.assertIn("PLAIN frame received", self.log_text())
        self.assertIn("PLAIN frame sent", self.log_text())

    def test_unreadable_plain_frame_closes_the_connection(self):
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=5)
        self.addCleanup(sock.close)
        member.do_handshake(sock, self.identity(), Log())
        sock.sendall((5).to_bytes(4, "big") + b"nojso")
        self.assertIsNone(framing.recv_json(sock))


class HandshakeTests(ServerTestCase):
    def refused(self, identity, weak=None):
        try:
            peer = self.connect(identity, weak)
        except (member.HandshakeError, OSError, framing.ProtocolError):
            return True
        return peer.closed_by_server()

    def test_good_member_gets_in(self):
        peer = self.connect(self.identity())
        self.assertTrue(peer.register(register_login_secret("M1", P, Q, G)[1]))

    def test_certificate_from_someone_other_than_the_founder_is_refused(self):
        key, cert = issue(certificates.generate_private_key(), "M1")
        self.assertTrue(self.refused(member.Identity("M1", key, cert, self.founder.public_key())))
        self.assertIn("founder signature INVALID", self.log_text())

    def test_certificate_for_another_group_is_refused(self):
        key = certificates.generate_private_key()
        cert = {"group": "1-2-3", "name": "M1", "expires": "2099-12-31",
                "public_key": certificates.public_key_to_pem(key.public_key())}
        cert["sig"] = self.founder.sign(canonical_json(cert), ec.ECDSA(hashes.SHA256())).hex()
        self.assertTrue(self.refused(member.Identity("M1", key, cert, self.founder.public_key())))
        self.assertIn("group mismatch", self.log_text())

    def test_certificate_with_a_non_member_name_is_refused(self):
        key, cert = issue(self.founder, "server")  # founder-signed, but not a member
        self.assertTrue(self.refused(member.Identity("server", key, cert, self.founder.public_key())))
        self.assertIn("does not name a member", self.log_text())

    def test_expired_certificate_is_refused(self):
        key, cert = issue(self.founder, "M1", expires="2000-01-01")
        self.assertTrue(self.refused(member.Identity("M1", key, cert, self.founder.public_key())))
        self.assertIn("EXPIRED", self.log_text())

    def test_bad_member_signature_is_refused(self):
        identity = self.identity()
        identity.private_key = certificates.generate_private_key()  # not the key in the cert
        self.assertTrue(self.refused(identity))
        self.assertIn("member signature INVALID", self.log_text())

    def test_certificate_lines_show_the_founder_signature(self):
        identity = self.identity()
        self.connect(identity).register(register_login_secret("M1", P, Q, G)[1])  # server done
        self.assertIn(f"M1: certificate OK (group {GROUP}) founder sig={short_sig(identity.certificate['sig'])}",
                      self.log_text())
        self.assertRegex(self.log_text(), r"M1: member signature OK: X=[0-9a-f]{8} Y=[0-9a-f]{8} "
                                          r"sig=[0-9a-f]{8}")

    def test_refused_certificate_line_shows_its_signature(self):
        key, cert = issue(certificates.generate_private_key(), "M1")
        self.assertTrue(self.refused(member.Identity("M1", key, cert, self.founder.public_key())))
        self.assertIn(f"sig={short_sig(cert['sig'])}", self.log_text())

    def test_member_rejecting_the_server_certificate_shows_the_values(self):
        identity = self.identity()
        identity.founder_public_key = certificates.generate_private_key().public_key()
        with self.assertRaises(member.HandshakeError) as caught:
            self.connect(identity)
        text = str(caught.exception)
        self.assertIn("server certificate REJECTED", text)
        self.assertRegex(text, r"founder signature INVALID \(msg hash [0-9a-f]{8}\)")
        self.assertIn(f"sig={short_sig(self.server.identity.certificate['sig'])}", text)

    def test_garbage_first_messages_do_not_crash_the_server(self):
        for hello in ({"cert": 1, "X": 2}, [1], "x", {"cert": {"name": ["M1"]}, "X": "00"},
                      {"cert": {}, "X": "04"}, None):
            with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as sock:
                framing.send_json(sock, hello)
                self.assertIsNone(framing.recv_json(sock))
        self.assertTrue(self.connect(self.identity()).register(  # still serving
            register_login_secret("M1", P, Q, G)[1]))


class WeakHandshakeTests(ServerTestCase):
    weak = "unsigned-handshake"

    def test_member_signature_is_not_checked_in_weak_mode(self):
        identity = self.identity()
        identity.private_key = certificates.generate_private_key()
        peer = self.connect(identity, member.UNSIGNED_HANDSHAKE)
        self.assertTrue(peer.register(register_login_secret("M1", P, Q, G)[1]))
        self.assertIn("NOT checked (weak)", self.log_text())

    def test_unsigned_member_is_accepted_in_weak_mode(self):
        peer = self.connect(self.identity(), member.UNSIGNED_HANDSHAKE)
        self.assertTrue(peer.register(register_login_secret("M1", P, Q, G)[1]))

    def test_server_does_not_sign_step_2_in_weak_mode(self):
        peer = self.connect(self.identity(), member.UNSIGNED_HANDSHAKE)
        self.assertTrue(peer.register(register_login_secret("M1", P, Q, G)[1]))  # server logged step 2
        self.assertIn("sig=(none)", self.log_text())

    def test_secure_member_refuses_the_unsigned_server(self):
        with self.assertRaises(member.HandshakeError) as caught:
            self.connect(self.identity())
        self.assertIn("server signature MISSING", str(caught.exception))


class RegisterEncodingTests(ServerTestCase):
    def test_x_m_must_be_lowercase_hex(self):
        X_M = register_login_secret("M1", P, Q, G)[1]
        for bad in (X_M, format(X_M, "X"), "0x" + format(X_M, "x")):
            peer = self.connect(self.identity())
            self.assertFalse(peer.ask({"op": "register", "X_M": bad})["ok"], bad)
        peer = self.connect(self.identity())
        self.assertTrue(peer.register(X_M))  # nothing was stored by the refusals


class UnsignedMemberTests(ServerTestCase):
    def test_unsigned_member_is_refused_by_the_secure_server(self):
        peer = self.connect(self.identity(), member.UNSIGNED_HANDSHAKE)
        self.assertTrue(peer.closed_by_server())
        self.assertIn("member signature INVALID", self.log_text())


class ChannelTests(ServerTestCase):
    def test_tampered_frame_closes_the_connection(self):
        peer = self.connect(self.identity())
        frame = bytearray(peer.channel.encrypt(b'{"op":"login-noninteractive-start"}'))
        frame[-1] ^= 1
        framing.send_bytes(peer.sock, bytes(frame))
        self.assertTrue(peer.closed_by_server())
        self.assertIn("decryption failed", self.log_text())

    def test_replayed_frame_closes_the_connection(self):
        peer = self.connect(self.identity())
        frame = peer.channel.encrypt(b'{"op":"login-noninteractive-start"}')
        framing.send_bytes(peer.sock, frame)
        peer.receive()
        framing.send_bytes(peer.sock, frame)
        self.assertTrue(peer.closed_by_server())
        self.assertIn("unexpected counter", self.log_text())

    def test_malformed_messages_close_only_that_connection(self):
        for message in (b"not json", b"[]", b'{"op":5}', b"[" * 50000):
            peer = self.connect(self.identity())
            framing.send_bytes(peer.sock, peer.channel.encrypt(message))
            self.assertTrue(peer.closed_by_server(), message[:10])
        self.connect(self.identity()).register(register_login_secret("M1", P, Q, G)[1])


class LoginTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.me = self.identity()
        self.peer = self.connect(self.me)
        self.x_M, self.X_M = register_login_secret("M1", P, Q, G)
        self.assertTrue(self.peer.register(self.X_M))

    def test_bad_interactive_proof_rejected(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = int(self.peer.ask({"op": "login-interactive", "R": format(R, "x")})["e"], 16)
        z = (make_interactive_response(self.x_M, k, e, Q) + 1) % Q
        self.assertFalse(self.peer.ask({"op": "login-proof", "z": format(z, "x")})["ok"])

    def test_login_with_the_wrong_secret_rejected(self):
        self.assertFalse(self.peer.login_interactive(register_login_secret("M1", P, Q, G)[0]))

    def test_the_server_uses_the_stored_R_not_one_sent_with_the_proof(self):
        # Without x_M, someone who may pick R after seeing e picks z and sets
        # R' = g^z * X_M^-e. That only passes if the server takes R from the proof.
        R = pow(G, 12345, P)
        e = int(self.peer.ask({"op": "login-interactive", "R": format(R, "x")})["e"], 16)
        z = 987654321
        forged_R = pow(G, z, P) * pow(pow(self.X_M, e, P), -1, P) % P
        reply = self.peer.ask({"op": "login-proof", "R": format(forged_R, "x"), "z": format(z, "x")})
        self.assertFalse(reply["ok"])

    def test_proof_without_first_sending_R_rejected(self):
        self.assertFalse(self.peer.ask({"op": "login-proof", "z": "1"})["ok"])

    def test_proof_cannot_be_used_twice(self):
        k, R = make_interactive_commitment(P, Q, G)
        e = int(self.peer.ask({"op": "login-interactive", "R": format(R, "x")})["e"], 16)
        z = make_interactive_response(self.x_M, k, e, Q)
        proof = {"op": "login-proof", "z": format(z, "x")}
        self.assertTrue(self.peer.ask(proof)["ok"])
        self.assertFalse(self.peer.ask(proof)["ok"])

    def test_invalid_group_element_R_rejected(self):
        for bad in (1, 0, P - 1, 11, P):
            reply = self.peer.ask({"op": "login-interactive", "R": format(bad, "x")})
            self.assertEqual(reply, {"op": "login-result", "ok": False}, bad)

    def test_invalid_group_element_X_M_rejected_at_registration(self):
        other = self.connect(self.identity("M2"))
        for bad in (1, 0, P - 1, 11, "0x4", None, -4, 4.0, True):
            wire = format(bad, "x") if isinstance(bad, int) else bad
            self.assertFalse(other.ask({"op": "register", "X_M": wire})["ok"], bad)
        self.assertTrue(other.register(self.X_M))  # a valid element is accepted

    def test_malformed_hex_rejected_without_crash(self):
        for bad in ("zz", "0x4", "", "-4", "4 ", "ABCDEF", 5, None, ["4"], "f" * 600, "é"):
            self.assertFalse(self.peer.ask({"op": "login-interactive", "R": bad})["ok"], bad)
            self.assertEqual(self.peer.ask({"op": "login-interactive", "R": "4"})["op"],
                             "login-challenge")
            self.assertFalse(self.peer.ask({"op": "login-proof", "z": bad})["ok"], bad)
        self.assertFalse(self.peer.ask({"op": "login-noninteractive-proof", "R": "zz", "z": "zz"})["ok"])
        self.assertFalse(self.peer.ask({"op": "login-interactive"})["ok"])

    def test_noninteractive_login_accepted(self):
        proof = self.peer.nonce_proof("M1", self.x_M, self.X_M)
        self.assertTrue(self.peer.ask(proof)["ok"])

    def test_replayed_nonce_rejected(self):
        proof = self.peer.nonce_proof("M1", self.x_M, self.X_M)
        self.assertTrue(self.peer.ask(proof)["ok"])
        self.assertFalse(self.peer.ask(proof)["ok"])  # N is used up
        self.assertIn("proof without an issued nonce", self.log_text())

    def test_recorded_proof_replayed_on_a_new_connection_rejected(self):
        proof = self.peer.nonce_proof("M1", self.x_M, self.X_M)
        self.assertTrue(self.peer.ask(proof)["ok"])
        thief = self.connect(self.me)
        self.assertFalse(thief.ask(proof)["ok"])                # no nonce issued to it
        thief.ask({"op": "login-noninteractive-start"})         # now it holds a fresh N'
        self.assertFalse(thief.ask(proof)["ok"])                # the proof is bound to the old N

    def test_noninteractive_bad_proof_rejected(self):
        proof = self.peer.nonce_proof("M1", self.x_M, self.X_M)
        proof["z"] = format((int(proof["z"], 16) + 1) % Q, "x")
        self.assertFalse(self.peer.ask(proof)["ok"])

    def test_noninteractive_invalid_R_rejected(self):
        self.peer.ask({"op": "login-noninteractive-start"})
        self.assertFalse(self.peer.ask({"op": "login-noninteractive-proof", "R": "1", "z": "0"})["ok"])

    def test_login_before_registering_rejected(self):
        stranger = self.connect(self.identity("M2"))
        reply = stranger.ask({"op": "login-interactive", "R": "4"})
        self.assertEqual(reply, {"op": "login-result", "ok": False})
        self.assertIn("no login key registered", self.log_text())


class RequestTests(ServerTestCase):
    def setUp(self):
        super().setUp()
        self.me = self.identity()
        self.peer = self.connect(self.me)
        x_M, X_M = register_login_secret("M1", P, Q, G)
        self.peer.register(X_M)
        self.assertTrue(self.peer.login_interactive(x_M))

    def ok(self, message):
        return self.peer.ask(message)["ok"]

    def test_valid_request_accepted_and_ledgered(self):
        self.assertTrue(self.ok(self.peer.request(1)))
        self.assertEqual(self.server.state.ledger[0]["seq"], 1)
        self.assertIn("ACCEPTED", self.log_text())

    def test_request_line_shows_the_signature_and_body(self):
        message = self.peer.request(1)
        self.assertTrue(self.ok(message))
        sig = short_sig(message["sig"])
        self.assertIn(f"M1: request seq=1 op='spend' body={{'amount': 10}} sig={sig} -> "
                      "signature OK, ACCEPTED, added to ledger", self.log_text())
        bad = self.peer.request(2, key=certificates.generate_private_key())
        self.assertFalse(self.ok(bad))
        self.assertIn(f"sig={short_sig(bad['sig'])} -> REJECTED", self.log_text())

    def test_sig_with_newline_cannot_fake_a_log_line(self):
        message = self.peer.request(1)
        message["sig"] = "ab\nM2: request seq=9 -> ACCEPTED"
        self.assertFalse(self.ok(message))
        request_lines = [line for line in self.log_text().splitlines() if "request seq=" in line]
        self.assertEqual(len(request_lines), 1)

    def test_ledger_entry_has_group_and_session_name(self):
        self.assertTrue(self.ok(self.peer.request(1)))
        entry = self.server.state.ledger[0]
        self.assertEqual((entry["group"], entry["name"]), (GROUP, "M1"))

    def test_op_with_newline_cannot_fake_a_log_line(self):
        message = self.peer.request(1)
        message["op"] = "x\nM2: request seq=9 -> ACCEPTED, added to ledger"
        self.assertFalse(self.ok(message))
        request_lines = [line for line in self.log_text().splitlines() if "request seq=" in line]
        self.assertEqual(len(request_lines), 1)  # the real line; the newline made no second one

    def test_seq_with_newline_cannot_fake_a_log_line(self):
        message = self.peer.request(1)
        message["seq"] = "9\nM2: request seq=9 -> ACCEPTED, added to ledger"
        self.assertFalse(self.ok(message))
        request_lines = [line for line in self.log_text().splitlines() if "request seq=" in line]
        self.assertEqual(len(request_lines), 1)

    def test_tampered_body_rejected(self):
        message = self.peer.request(1, body={"amount": 10})
        message["body"] = {"amount": 99999}
        self.assertFalse(self.ok(message))
        self.assertEqual(self.server.state.ledger, [])

    def test_non_increasing_seq_rejected(self):
        self.assertTrue(self.ok(self.peer.request(5)))
        self.assertFalse(self.ok(self.peer.request(5)))  # repeat
        self.assertFalse(self.ok(self.peer.request(3)))  # older
        self.assertTrue(self.ok(self.peer.request(6)))
        self.assertEqual(len(self.server.state.ledger), 2)

    def test_replayed_request_on_another_connection_rejected(self):
        message = self.peer.request(1)
        self.assertTrue(self.ok(message))
        again = self.connect(self.me)
        self.assertFalse(again.ask(message)["ok"])  # not logged in on that connection

    def test_request_signed_by_another_key_rejected(self):
        self.assertFalse(self.ok(self.peer.request(1, key=certificates.generate_private_key())))

    def test_request_signed_for_another_name_rejected(self):
        self.assertFalse(self.ok(self.peer.request(1, name="M2")))

    def test_request_signed_for_another_group_rejected(self):
        message = self.peer.request(1)
        transcript = request_transcript("1-2", "M1", 1, "spend", {"amount": 10})
        message["sig"] = self.me.private_key.sign(
            canonical_json(transcript), ec.ECDSA(hashes.SHA256())).hex()
        self.assertFalse(self.ok(message))

    def test_request_with_group_or_name_fields_rejected(self):
        for extra in ({"group": GROUP}, {"name": "M1"}):
            message = self.peer.request(1)
            message.update(extra)
            self.assertFalse(self.ok(message), extra)

    def test_handout_shape_request_accepted(self):
        message = self.peer.request(1)
        self.assertEqual(set(message), {"op", "seq", "body", "sig"})
        self.assertTrue(self.ok(message))

    def test_request_on_the_wire_is_exactly_op_seq_body_sig(self):
        message = self.peer.request(1)
        self.assertEqual(set(message), {"op", "seq", "body", "sig"})
        self.assertEqual(message["op"], "spend")
        self.assertNotIn("request", message)
        self.assertTrue(self.ok(message))

    def test_unknown_op_without_login_rejected_not_accepted(self):
        fresh = self.connect(self.identity("M2"))
        message = fresh.request(1)
        message["op"] = "frobnicate"
        self.assertEqual(fresh.ask(message), {"op": "request-result", "ok": False})
        self.assertEqual(self.server.state.ledger, [])
        self.assertNotIn("ACCEPTED", self.log_text())

    def test_control_op_names_are_not_requests(self):
        message = self.peer.request(1)
        message["op"] = "register"  # handled as the register control message, not a request
        self.assertEqual(self.peer.ask(message)["op"], "register-result")
        self.assertEqual(self.server.state.ledger, [])

    def test_request_before_login_rejected(self):
        fresh = self.connect(self.identity("M2"))
        self.assertFalse(fresh.ask(fresh.request(1))["ok"])

    def test_malformed_requests_rejected_without_crash(self):
        for bad in ({"op": "spend"}, {"op": "spend", "seq": "x"}, {"op": "spend", "name": "M1", "seq": 1},
                    {"op": "request"}, {"op": "spend", "seq": 1, "body": 5, "sig": 7}):
            self.assertFalse(self.ok(bad))
        self.assertTrue(self.ok(self.peer.request(1)))


class NonceBookTests(unittest.TestCase):
    def test_secure_nonce_book_is_single_use(self):
        book = NonceBook()
        N = book.issue()
        self.assertTrue(book.consume(N))
        self.assertFalse(book.consume(N))
        self.assertFalse(book.consume(N + 1))
        self.assertNotEqual(book.issue(), book.issue())

    def test_unused_nonces_are_capped_and_oldest_dropped(self):
        book = NonceBook()
        first = book.issue()
        for _ in range(server.MAX_OUTSTANDING_NONCES):
            book.issue()
        self.assertEqual(len(book.outstanding), server.MAX_OUTSTANDING_NONCES)
        self.assertFalse(book.consume(first))

    def test_weak_nonce_books_do_the_opposite(self):
        fixed = NonceBook("fixed-nonce")
        self.assertEqual(fixed.issue(), fixed.issue())
        self.assertTrue(fixed.consume(fixed.issue()) and fixed.consume(fixed.issue()))
        none = NonceBook("no-nonce")
        self.assertEqual(none.issue(), 0)
        self.assertTrue(none.consume(0) and none.consume(0))


class FixedNonceTests(ServerTestCase):
    weak = "fixed-nonce"

    def test_recorded_proof_replays_on_a_new_connection(self):
        peer = self.connect(self.identity())
        x_M, X_M = register_login_secret("M1", P, Q, G)
        peer.register(X_M)
        proof = peer.nonce_proof("M1", x_M, X_M)
        self.assertTrue(peer.ask(proof)["ok"])
        thief = self.connect(self.identity())
        thief.ask({"op": "login-noninteractive-start"})
        self.assertTrue(thief.ask(proof)["ok"])  # the weakness attack A4 uses


class ChallengeSizeTests(ServerTestCase):
    def challenges(self, count=30):
        peer = self.connect(self.identity())
        peer.register(register_login_secret("M1", P, Q, G)[1])
        return [int(peer.ask({"op": "login-interactive", "R": "4"})["e"], 16)
                for _ in range(count)]

    def test_challenge_is_128_bits_by_default(self):
        es = self.challenges()
        self.assertTrue(all(e < 2**128 for e in es))
        self.assertTrue(any(e >= 256 for e in es))


class ShortChallengeTests(ChallengeSizeTests):
    weak = "short-challenge"

    def test_challenge_is_only_8_bits(self):
        self.assertTrue(all(e < 256 for e in self.challenges()))

    test_challenge_is_128_bits_by_default = None


class FlakyListener:
    """Wraps a real listening socket; the first accept() fails like EMFILE does."""

    def __init__(self, listener):
        self.listener = listener
        self.failures_left = 1

    def accept(self):
        if self.failures_left:
            self.failures_left -= 1
            raise OSError(24, "Too many open files")
        return self.listener.accept()

    def __getattr__(self, attribute):
        return getattr(self.listener, attribute)


class AcceptErrorTests(ServerTestCase):
    def setUp(self):
        self.founder = certificates.generate_private_key()
        server_key, server_cert = issue(self.founder, "server")
        self.log = Log()
        self.server = Server(ServerIdentity(server_key, server_cert, self.founder.public_key()),
                             self.log, "127.0.0.1", 0, self.weak)
        self.server.listener = FlakyListener(self.server.listener)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.close)

    def test_transient_accept_error_is_logged_and_server_keeps_serving(self):
        peer = self.connect(self.identity())
        self.assertTrue(peer.register(pow(G, 5, P)))  # a full round trip after the failure
        self.assertIn("accept failed", self.log_text())
        self.assertIn("M1: connected", self.log_text())
        self.assertTrue(self.thread.is_alive())

    def test_loop_stops_after_close(self):
        self.server.close()
        self.thread.join(timeout=5)
        self.assertFalse(self.thread.is_alive())


if __name__ == "__main__":
    unittest.main()
