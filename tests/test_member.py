"""Member side of Milestone 1, against a hand-written server over a real socket.

The certificate check (check_certificate) is replaced here; everything
else in the handshake and channel (signatures, ECDH, HKDF, AES-GCM) is real.
RoundTripTests also needs p, q, g, send_bytes/recv_bytes and sign_request: it
supplies them only while develop does not have them.
"""
import contextlib
import json
import secrets
import socket
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from cryptography.exceptions import InvalidSignature

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import config, framing, member, requests
from treasury.channel import (
    ChannelError, SecureChannel, derive_directional_keys, generate_p256_keypair,
    public_key_from_hex, public_key_to_hex,
)
from treasury.config import GROUP
from treasury.encoding import H, canonical_json
from treasury.framing import ProtocolError, recv_json, send_json
from treasury.requests import CONTROL_OPS


class Log:
    def __init__(self):
        self.lines = []

    def info(self, message, *args):
        self.lines.append(message % args if args else message)

    warning = error = info


def certificate(name, key):
    pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                        serialization.PublicFormat.SubjectPublicKeyInfo)
    return {"group": GROUP, "name": name, "public_key": pem.decode(),
            "expires": "2099-12-31", "sig": "00"}


def sign(key, value):
    return key.sign(canonical_json(value), ec.ECDSA(hashes.SHA256())).hex()


def send_ignoring_hang_up(sock, data):
    """sendall that stops quietly if the other side has closed."""
    with contextlib.suppress(OSError):
        sock.sendall(data)


class HandshakeTests(unittest.TestCase):
    def setUp(self):
        self.server_key, self.member_key = generate_p256_keypair(), generate_p256_keypair()
        self.identity = member.Identity("M1", self.member_key, certificate("M1", self.member_key), None)
        self.seen = {}

    def run_handshake(self, spoil=lambda reply, X: reply, weak=None, certificate_ok=True):
        ours, theirs = socket.socketpair()
        for s in (ours, theirs):
            s.settimeout(5)
            self.addCleanup(s.close)

        def server():
            hello = recv_json(theirs)
            X = hello["X"]
            y = generate_p256_keypair()
            Y = public_key_to_hex(y.public_key())
            signature = sign(self.server_key, ["hs-server", GROUP, "M1", X, Y])
            reply = {"cert": certificate("server", self.server_key), "Y": Y, "sig": signature}
            send_json(theirs, spoil(reply, X))
            with contextlib.suppress(OSError, ProtocolError):
                self.seen.update(X=X, Y=Y, hello=hello, reply=recv_json(theirs))
            if self.seen.get("reply") is None:
                return  # the member hung up
            secret = y.exchange(ec.ECDH(), public_key_from_hex(X))
            to_server, to_member = derive_directional_keys(secret, "M1", X, Y)
            self.seen["channel"] = SecureChannel(to_member, to_server)

        thread = threading.Thread(target=server, daemon=True)
        thread.start()
        try:
            with mock.patch.object(member, "check_certificate", return_value=(certificate_ok, "test reason")) as check:
                channel = member.do_handshake(ours, self.identity, Log(), weak)
                check.assert_called_once()
                self.assertEqual(check.call_args.args[2], "server")
        finally:
            ours.close()
            thread.join(5)
        return channel

    def test_secure_handshake_gives_matching_keys_and_our_signature(self):
        channel = self.run_handshake()
        X, Y = self.seen["X"], self.seen["Y"]
        self.member_key.public_key().verify(
            bytes.fromhex(self.seen["reply"]["sig"]),
            canonical_json(["hs-member", GROUP, "M1", X, Y]), ec.ECDSA(hashes.SHA256()))
        self.assertEqual(set(self.seen["hello"]), {"cert", "X"})
        server = self.seen["channel"]
        self.assertEqual(server.decrypt(channel.encrypt(b"hello")), b"hello")
        self.assertEqual(channel.decrypt(server.encrypt(b"hi")), b"hi")

    def test_x_is_fresh_for_every_connection(self):
        self.run_handshake()
        first = self.seen["X"]
        self.seen = {}
        self.run_handshake()
        self.assertNotEqual(first, self.seen["X"])

    def test_bad_server_replies_are_refused_before_we_sign(self):
        other = generate_p256_keypair()
        other_Y = public_key_to_hex(other.public_key())
        cases = {
            "missing signature": lambda r, X: {k: v for k, v in r.items() if k != "sig"},
            "empty signature": lambda r, X: {**r, "sig": ""},
            "wrong type of signature": lambda r, X: {**r, "sig": 5},
            "someone else's signature":
                lambda r, X: {**r, "sig": sign(other, ["hs-server", GROUP, "M1", X, r["Y"]])},
            "Y replaced by Mallory's": lambda r, X: {**r, "Y": other_Y},
            "signature for another member":
                lambda r, X: {**r, "sig": sign(self.server_key, ["hs-server", GROUP, "M2", X, r["Y"]])},
            "signature for another group":
                lambda r, X: {**r, "sig": sign(self.server_key, ["hs-server", "1-2", "M1", X, r["Y"]])},
            "Y not a point": lambda r, X: {**r, "Y": "04" + "11" * 64},
            "Y missing": lambda r, X: {k: v for k, v in r.items() if k != "Y"},
            "not an object": lambda r, X: [1, 2],
        }
        for name, spoil in cases.items():
            with self.subTest(name):
                self.seen = {}
                with self.assertRaises(member.HandshakeError):
                    self.run_handshake(spoil)
                self.assertIsNone(self.seen.get("reply"))  # we signed nothing

    def test_json_that_cannot_be_loaded_is_refused_without_a_crash(self):
        for payload in (b"[" * 100_000, b"1" * 5_000, b"{", b"\xff"):
            with self.subTest(payload[:5]):
                ours, theirs = socket.socketpair()
                with ours, theirs:
                    ours.settimeout(5)
                    theirs.settimeout(5)
                    # The frame is far bigger than a socket pair holds on some
                    # systems (about 16 KB on macOS), so it is sent from its own
                    # thread while the member reads; sent first, it would block
                    # forever waiting for a reader.
                    sender = threading.Thread(
                        target=send_ignoring_hang_up,
                        args=(theirs, len(payload).to_bytes(4, "big") + payload), daemon=True)
                    sender.start()
                    with self.assertRaises((member.HandshakeError, ProtocolError)):
                        member.do_handshake(ours, self.identity, Log())
                    ours.close()  # wakes the sender if the member stopped reading
                    sender.join(5)
                    self.assertFalse(sender.is_alive())

    def test_refused_certificate_stops_the_handshake(self):
        for weak in (None, member.UNSIGNED_HANDSHAKE):
            self.seen = {}
            with self.assertRaises(member.HandshakeError):
                self.run_handshake(weak=weak, certificate_ok=False)

    def test_unsigned_handshake_only_with_its_flag(self):
        spoil = lambda r, X: {**r, "sig": ""}  # noqa: E731
        self.run_handshake(spoil, weak=member.UNSIGNED_HANDSHAKE)
        self.assertEqual(self.seen["reply"], {"sig": ""})
        self.seen = {}
        for weak in (None, member.NO_ENCRYPTION):
            with self.assertRaises(member.HandshakeError):
                self.run_handshake(spoil, weak=weak)


# Test-only safe-prime group, used while config.py has no p, q, g.
TEST_Q = 0xf9e968543298fdf7f50052f8e9d4a8780f9df4fec65054658744850ce5ae05c5


def send_frame(sock, payload):
    sock.sendall(len(payload).to_bytes(4, "big") + payload)


def recv_frame(sock):
    def exactly(count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                return None
            data += chunk
        return data

    header = exactly(4)
    return None if header is None else exactly(int.from_bytes(header, "big"))


def signed_request(key, group, name, seq, op, body):
    return {"group": group, "name": name, "seq": seq, "op": op, "body": body,
            "sig": sign(key, ["request", group, name, seq, op, body])}


class RoundTripServer:
    """The server of docs/WIRE_PROTOCOL.md, written out from the handout.

    It makes every check itself and records each decrypted message in order.
    `tamper` may replace an encrypted reply: tamper(op, frame, earlier_frames).
    """

    def __init__(self, p, q, g):
        self.p, self.q, self.g = p, q, g
        self.key = generate_p256_keypair()
        self.registered, self.messages, self.raw = None, [], []
        self.ledger, self.last_seq, self.logins = [], 0, []
        self.hang_up_on = None
        self.tamper = lambda op, frame, earlier: frame
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        self.errors = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.listener.accept()
            except OSError:
                return
            conn.settimeout(5)
            with conn:
                try:
                    self._serve(conn)
                except OSError:
                    pass  # the member hung up
                except Exception as exc:  # reported by the test's tearDown
                    self.errors.append(repr(exc))

    def _serve(self, conn):
        hello = recv_json(conn)
        X = hello["X"]
        y = generate_p256_keypair()
        Y = public_key_to_hex(y.public_key())
        send_json(conn, {"cert": certificate("server", self.key), "Y": Y,
                         "sig": sign(self.key, ["hs-server", GROUP, "M1", X, Y])})
        if recv_json(conn) is None:
            return
        self.member_key = serialization.load_pem_public_key(hello["cert"]["public_key"].encode())
        to_server, to_member = derive_directional_keys(
            y.exchange(ec.ECDH(), public_key_from_hex(X)), "M1", X, Y)
        channel = SecureChannel(to_member, to_server)
        self.logged_in, self.R, self.e, self.N = False, None, None, None
        sent = []
        while (frame := recv_frame(conn)) is not None:
            self.raw.append(frame)
            message = json.loads(channel.decrypt(frame))
            self.messages.append(message)
            if message["op"] == self.hang_up_on:
                return
            reply = self._answer(message)
            out = channel.encrypt(json.dumps(reply).encode())
            send_frame(conn, self.tamper(reply["op"], out, sent))
            sent.append(out)

    def _proof_ok(self, R, z, e):
        X_M, p = self.registered, self.p
        ok = (X_M is not None and 1 < R < p and pow(R, self.q, p) == 1
              and pow(self.g, z, p) == R * pow(X_M, e, p) % p)
        self.logged_in = self.logged_in or ok
        self.logins.append(ok)
        return {"op": "login-result", "ok": ok}

    def _answer(self, m):
        op = m["op"]
        if op == "register":
            first = self.registered is None
            if first:
                # docs/WIRE_PROTOCOL.md: X_M is a lowercase hex string
                assert isinstance(m["X_M"], str) and m["X_M"] == m["X_M"].lower()
                X_M = int(m["X_M"], 16)
                assert pow(X_M, self.q, self.p) == 1
                self.registered = X_M
            return {"op": "register-result", "ok": first}
        if op == "login-interactive":
            self.R, self.e = int(m["R"], 16), secrets.randbits(128)
            return {"op": "login-challenge", "e": format(self.e, "x")}
        if op == "login-proof":
            return self._proof_ok(self.R, int(m["z"], 16), self.e)
        if op == "login-noninteractive-start":
            self.N = secrets.randbits(128)
            return {"op": "login-nonce", "N": format(self.N, "x")}
        if op == "login-noninteractive-proof":
            R = int(m["R"], 16)
            return self._proof_ok(R, int(m["z"], 16),
                                  H("login", "M1", self.registered or 1, R, self.N, q=self.q))
        assert op not in CONTROL_OPS, op
        r = m  # any other op is a request: the message is {"op", "seq", "body", "sig"}
        try:
            self.member_key.verify(
                bytes.fromhex(r["sig"]),
                canonical_json(["request", GROUP, "M1", r["seq"], r["op"], r["body"]]),
                ec.ECDSA(hashes.SHA256()))
            ok = self.logged_in and r["seq"] > self.last_seq
        except InvalidSignature:
            ok = False
        if ok:
            self.last_seq = r["seq"]
            self.ledger.append((r["seq"], r["op"], r["body"]))
        return {"op": "request-result", "ok": ok}


class RoundTripTests(unittest.TestCase):
    """register, both logins and signed requests through MemberClient."""

    def setUp(self):
        if not hasattr(config, "p"):
            self.patch(config, p=2 * TEST_Q + 1, q=TEST_Q, g=4)
        if not hasattr(framing, "send_bytes"):
            self.patch(framing, send_bytes=send_frame, recv_bytes=recv_frame)
        self.member_key = generate_p256_keypair()
        try:
            requests.sign_request(self.member_key, GROUP, "M1", 1, "probe", {})
        except NotImplementedError:
            self.patch(member, sign_request=signed_request)
        self.patch(member, check_certificate=lambda *args: (True, "test"))
        self.server = RoundTripServer(config.p, config.q, config.g)
        self.addCleanup(self.server.listener.close)
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = Path(directory.name)
        self.identity = member.Identity("M1", self.member_key, certificate("M1", self.member_key), None)
        self.log = Log()

    def tearDown(self):
        self.assertEqual(self.server.errors, [])

    def patch(self, target, **values):
        patcher = mock.patch.multiple(target, create=True, **values)
        patcher.start()
        self.addCleanup(patcher.stop)

    def client(self):
        return member.MemberClient(self.identity, member.MemberStore(self.directory, "M1"),
                                   "127.0.0.1", self.server.port, self.log)

    def ops(self):
        return [m["op"] for m in self.server.messages]

    def test_register_both_logins_and_requests_end_to_end(self):
        with self.client() as c:
            self.assertTrue(c.register())
            self.assertTrue(c.login_interactive())
            self.assertTrue(c.login_noninteractive())
            self.assertTrue(c.send_request("spend", {"amount": 50, "reason": "pizza"}))
            self.assertTrue(c.send_request("spend", {"amount": 5, "reason": "tea"}))
            x_M = c.store.x_M
        self.assertEqual(self.ops(), [
            "register", "login-interactive", "login-proof", "login-noninteractive-start",
            "login-noninteractive-proof", "spend", "spend"])
        self.assertEqual(self.server.logins, [True, True])
        self.assertEqual(self.server.ledger, [(1, "spend", {"amount": 50, "reason": "pizza"}),
                                              (2, "spend", {"amount": 5, "reason": "tea"})])
        self.assertEqual(self.server.registered, pow(config.g, x_M, config.p))

    def test_messages_are_the_wire_protocol_and_nothing_secret_is_sent_or_logged(self):
        with self.client() as c:
            c.register(), c.login_interactive(), c.login_noninteractive()
            c.send_request("spend", {"amount": 50})
            x_M = c.store.x_M
        self.assertEqual([set(m) for m in self.server.messages], [
            {"op", "X_M"}, {"op", "R"}, {"op", "z"}, {"op"}, {"op", "R", "z"},
            {"op", "seq", "body", "sig"}])
        self.assertEqual(self.server.messages[-1]["op"], "spend")
        everything = json.dumps(self.server.messages) + "\n".join(self.log.lines)
        self.assertNotIn(format(x_M, "x"), everything)
        self.assertNotIn(str(x_M), everything)

    def test_every_frame_is_encrypted_with_a_counter_from_zero(self):
        with self.client() as c:
            c.register(), c.login_interactive()
            c.send_request("spend", {"amount": 50, "reason": "pizza"})
        self.assertEqual([int.from_bytes(f[:12], "big") for f in self.server.raw], [0, 1, 2, 3])
        for frame in self.server.raw:
            self.assertNotIn(b'"op"', frame)
            self.assertNotIn(b"pizza", frame)

    def test_second_registration_is_reported_as_refused(self):
        with self.client() as c:
            self.assertTrue(c.register())
            self.assertFalse(c.register())

    def test_login_fails_when_the_server_has_another_secret(self):
        self.server.registered = pow(config.g, 12345, config.p)
        with self.client() as c:
            self.assertFalse(c.login_interactive())
            self.assertFalse(c.login_noninteractive())
        self.assertEqual(self.server.logins, [False, False])

    def test_login_proofs_are_fresh_every_time(self):
        with self.client() as c:
            c.register()
            for _ in range(2):
                self.assertTrue(c.login_interactive())
                self.assertTrue(c.login_noninteractive())
        values = [m["R"] for m in self.server.messages if "R" in m]
        self.assertEqual(len(set(values)), 4)

    def test_request_before_login_is_rejected_and_its_number_is_never_reused(self):
        with self.client() as c:
            c.register()
            self.assertFalse(c.send_request("spend", {"amount": 1}))
            c.login_interactive()
            self.assertTrue(c.send_request("spend", {"amount": 2}))
        with self.client() as c:  # a new run, with the stored state
            c.login_noninteractive()
            self.assertTrue(c.send_request("spend", {"amount": 3}))
        seqs = [m["seq"] for m in self.server.messages if m["op"] == "spend"]
        self.assertEqual(seqs, [1, 2, 3])

    def test_server_hanging_up_in_the_middle_closes_the_connection(self):
        for op in ("register", "login-interactive", "login-proof", "login-noninteractive-start",
                   "login-noninteractive-proof", "spend"):
            with self.subTest(op):
                self.server.hang_up_on = op
                c = self.client()
                with c:
                    with self.assertRaises((member.MemberError, OSError)):
                        c.register(), c.login_interactive(), c.login_noninteractive()
                        c.send_request("spend", {})
                    self.assertIsNone(c.sock)  # closed at once, not only at the end

    def test_changed_or_replayed_reply_closes_the_connection(self):
        def flip(op, frame, earlier):
            return frame[:-1] + bytes([frame[-1] ^ 1]) if op == "login-result" else frame

        def replay(op, frame, earlier):
            return earlier[-1] if op == "login-result" else frame

        for tamper in (flip, replay):
            with self.subTest(tamper.__name__):
                self.server.tamper = tamper
                c = self.client()
                with c:
                    with self.assertRaises(ChannelError):
                        c.register()
                        c.login_interactive()
                    self.assertIsNone(c.sock)


if __name__ == "__main__":
    unittest.main()
