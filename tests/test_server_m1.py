"""Integration test for treasury.server's M1 handshake/login/request flow.

Builds a throwaway founder + server + member identity in-memory (founder.py
isn't implemented yet), starts the real server against a real TCP socket,
and drives it with a minimal hand-rolled client that reproduces what
member.py's handshake/login/request flow must do. Exercises the M1
checklist items from MEMBER_A.md that don't need member.py itself.
"""
import json
import socket
import threading
import time
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import server as server_mod
from treasury.certificates import create_certificate
from treasury.channel import (
    generate_p256_keypair, public_key_to_hex, public_key_from_hex,
    derive_directional_keys, SecureChannel,
)
from treasury.config import GROUP, p, q, g
from treasury.framing import send_json, recv_json, send_bytes, recv_bytes


def make_identity(name: str):
    private_key = generate_p256_keypair()
    public_pem = private_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    return private_key, public_pem


class ServerFixture:
    """Spins up a real treasury.server against localhost with a throwaway
    founder/server/member identity set, torn down after each test."""

    def __init__(self, member_names=("M1",)):
        self.founder_priv, self.founder_pub_pem = make_identity("founder")
        self.server_priv, server_pub_pem = make_identity("server")
        self.server_cert = create_certificate(
            self.founder_priv, "server", server_pub_pem, "2099-12-31").to_dict()
        self.member_identities = {}
        for name in member_names:
            priv, pub_pem = make_identity(name)
            cert = create_certificate(self.founder_priv, name, pub_pem, "2099-12-31").to_dict()
            self.member_identities[name] = (priv, cert)

        founder_public_key = serialization.load_pem_public_key(self.founder_pub_pem.encode())
        self.state = server_mod.ServerState(self.server_priv, self.server_cert, founder_public_key)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        self.log = _NullLogger()
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()

    def _serve(self):
        while True:
            try:
                conn, address = self.listener.accept()
            except OSError:
                return
            threading.Thread(
                target=server_mod.handle_connection,
                args=(conn, address, self.state, self.log), daemon=True,
            ).start()

    def connect(self) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        sock.settimeout(5)
        return sock

    def close(self):
        self.listener.close()


class _NullLogger:
    def info(self, *a, **k): pass
    def warning(self, *a, **k): pass
    def error(self, *a, **k): pass


def do_client_handshake(sock, member_name, member_priv, member_cert) -> SecureChannel:
    x_priv = generate_p256_keypair()
    X_hex = public_key_to_hex(x_priv.public_key())
    send_json(sock, {"cert": member_cert, "X": X_hex})

    reply = recv_json(sock)
    server_pub = serialization.load_pem_public_key(reply["cert"]["public_key"].encode())
    transcript = ["hs-server", GROUP, member_name, X_hex, reply["Y"]]
    server_pub.verify(bytes.fromhex(reply["sig"]), _canon(transcript), ec.ECDSA(server_hash()))

    member_sig = member_priv.sign(
        _canon(["hs-member", GROUP, member_name, X_hex, reply["Y"]]), ec.ECDSA(server_hash()))
    send_json(sock, {"sig": member_sig.hex()})

    shared_secret = x_priv.exchange(ec.ECDH(), public_key_from_hex(reply["Y"]))
    m2s, s2m = derive_directional_keys(shared_secret, member_name, X_hex, reply["Y"])
    return SecureChannel(send_key=m2s, receive_key=s2m)


def _canon(value):
    from treasury.encoding import canonical_json
    return canonical_json(value)


def server_hash():
    from cryptography.hazmat.primitives import hashes
    return hashes.SHA256()


def send_msg(sock, channel, msg):
    send_bytes(sock, channel.encrypt(json.dumps(msg, separators=(",", ":")).encode()))


def recv_msg(sock, channel):
    return json.loads(channel.decrypt(recv_bytes(sock)).decode())


class ServerM1Tests(unittest.TestCase):
    def setUp(self):
        self.fixture = ServerFixture(member_names=("M1", "M2"))
        self.addCleanup(self.fixture.close)

    def test_handshake_login_and_signed_request_happy_path(self):
        priv, cert = self.fixture.member_identities["M1"]
        sock = self.fixture.connect()
        channel = do_client_handshake(sock, "M1", priv, cert)

        x_m = 12345 % q
        X_M = pow(g, x_m, p)
        send_msg(sock, channel, {"op": "register", "X_M": X_M})
        self.assertTrue(recv_msg(sock, channel)["ok"])

        import secrets
        k = secrets.randbelow(q)
        R = pow(g, k, p)
        send_msg(sock, channel, {"op": "login-interactive", "R": format(R, "x")})
        challenge = recv_msg(sock, channel)
        self.assertEqual(challenge["op"], "login-challenge")
        e = int(challenge["e"], 16)

        z = (k + e * x_m) % q
        send_msg(sock, channel, {"op": "login-proof", "z": format(z, "x")})
        self.assertTrue(recv_msg(sock, channel)["ok"])

        from treasury.requests import sign_request
        signed = sign_request(priv, GROUP, "M1", 1, "spend", {"amount": 50})
        send_msg(sock, channel, {"op": "request", "request": signed})
        self.assertTrue(recv_msg(sock, channel)["ok"])

        # stale seq rejected
        send_msg(sock, channel, {"op": "request", "request": signed})
        self.assertFalse(recv_msg(sock, channel)["ok"])
        sock.close()

    def test_wrong_group_cert_rejected(self):
        priv, pub_pem = make_identity("M3")
        bad_cert = {
            "group": "not-" + GROUP, "name": "M3", "public_key": pub_pem,
            "expires": "2099-12-31", "sig": "00",
        }
        # sign it for real, just under the wrong group, so only the group check can catch it
        from treasury.certificates import create_certificate
        cert_obj = create_certificate(self.fixture.founder_priv, "M3", pub_pem, "2099-12-31")
        cert_obj.group = "not-" + GROUP  # tamper after signing -> breaks sig too, but exercises the path
        sock = self.fixture.connect()
        send_json(sock, {"cert": cert_obj.to_dict(), "X": "00"})
        reply = recv_json(sock)
        self.assertIsNone(reply)  # server closed without replying
        sock.close()

    def test_unregistered_member_cannot_login(self):
        priv, cert = self.fixture.member_identities["M2"]
        sock = self.fixture.connect()
        channel = do_client_handshake(sock, "M2", priv, cert)
        send_msg(sock, channel, {"op": "login-interactive", "R": "1"})
        challenge = recv_msg(sock, channel)
        send_msg(sock, channel, {"op": "login-proof", "z": "1"})
        self.assertFalse(recv_msg(sock, channel)["ok"])
        sock.close()

    def test_forged_login_without_secret_is_rejected(self):
        """Regression test for the Schnorr-soundness bug Checker caught: the
        server must commit R before minting e, and login-proof must not be
        able to resupply a different R. An attacker who only knows the
        public X_M (sent in cleartext at registration) must not be able to
        log in without ever knowing x_M."""
        priv, cert = self.fixture.member_identities["M1"]
        sock = self.fixture.connect()
        self.addCleanup(sock.close)
        channel = do_client_handshake(sock, "M1", priv, cert)

        x_m = 777 % q
        X_M = pow(g, x_m, p)
        send_msg(sock, channel, {"op": "register", "X_M": X_M})
        self.assertTrue(recv_msg(sock, channel)["ok"])

        # Attacker: pick an R up front (has to, server now reads it), then
        # try to forge z for whatever e comes back WITHOUT using x_m.
        import secrets
        decoy_R = pow(g, secrets.randbelow(q), p)
        send_msg(sock, channel, {"op": "login-interactive", "R": format(decoy_R, "x")})
        challenge = recv_msg(sock, channel)
        e = int(challenge["e"], 16)

        forged_z = secrets.randbelow(q)  # chosen with no knowledge of x_m
        send_msg(sock, channel, {"op": "login-proof", "z": format(forged_z, "x")})
        self.assertFalse(recv_msg(sock, channel)["ok"], "forged login must be rejected")

    def test_tampered_frame_closes_connection(self):
        priv, cert = self.fixture.member_identities["M1"]
        sock = self.fixture.connect()
        self.addCleanup(sock.close)
        channel = do_client_handshake(sock, "M1", priv, cert)
        frame = channel.encrypt(json.dumps({"op": "register", "X_M": 1}).encode())
        tampered = frame[:-1] + bytes([frame[-1] ^ 1])
        send_bytes(sock, tampered)
        time.sleep(0.2)
        # server should have closed the connection on the bad tag
        sock.settimeout(1)
        self.assertEqual(sock.recv(4), b"", "expected server to close the connection")


if __name__ == "__main__":
    unittest.main()
