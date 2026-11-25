"""Member side of the handshake, against a hand-written server over a real socket.

verify_certificate is not on develop yet, so it is replaced here; everything
else (signatures, ECDH, HKDF, AES-GCM) is real.
"""
import contextlib
import socket
import threading
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import member
from treasury.channel import (
    SecureChannel, derive_directional_keys, generate_p256_keypair,
    public_key_from_hex, public_key_to_hex,
)
from treasury.config import GROUP
from treasury.encoding import canonical_json
from treasury.framing import ProtocolError, recv_json, send_json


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
            with mock.patch.object(member, "verify_certificate", return_value=certificate_ok) as check:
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
                    theirs.sendall(len(payload).to_bytes(4, "big") + payload)
                    with self.assertRaises((member.HandshakeError, ProtocolError)):
                        member.do_handshake(ours, self.identity, Log())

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


if __name__ == "__main__":
    unittest.main()
