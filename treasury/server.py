"""Milestone 1+ treasury server: persistent per-connection secure channel,
login, and signed requests. Baseline cleartext smoke test is gone — see
docs/WIRE_PROTOCOL.md for the post-handshake message envelope.
"""
import argparse
import secrets
import socket
import threading

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization

from .config import HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, validate_group
from .logging_utils import get_logger
from .framing import send_json, recv_json, send_bytes, recv_bytes, ProtocolError
from .channel import (
    generate_p256_keypair, public_key_to_hex, public_key_from_hex,
    build_handshake_transcript, derive_directional_keys, SecureChannel, ChannelError,
)
from .certificates import verify_certificate
from .login import verify_interactive_login, verify_noninteractive_login
from .requests import verify_request


class ServerState:
    """State shared across all connections — must be lock-protected, since
    MEMBER_A.md mandates a thread-per-connection server and Checker flagged
    a TOCTOU risk on used_nonces under concurrency."""

    def __init__(self, private_key, certificate: dict, founder_public_key):
        self.private_key = private_key
        self.certificate = certificate
        self.founder_public_key = founder_public_key
        self.lock = threading.Lock()
        self.registered_X_M: dict[str, int] = {}
        self.last_sequence: dict[str, int] = {}
        self.used_nonces: dict[str, set] = {}


def _sign(private_key, transcript: list) -> str:
    from .encoding import canonical_json
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    return private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256())).hex()


def _verify_sig(public_key, transcript: list, sig_hex: str) -> bool:
    from .encoding import canonical_json
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        public_key.verify(bytes.fromhex(sig_hex), canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError):
        return False


def do_handshake(conn: socket.socket, state: ServerState, log) -> tuple[str, SecureChannel, dict] | None:
    """Steps 1-3 of the M1 handshake. Returns (member_name, channel, member_cert)
    on success, or None (connection already unusable) on any failure."""
    hello = recv_json(conn)
    if not isinstance(hello, dict) or "cert" not in hello or "X" not in hello:
        log.warning("handshake: malformed hello")
        return None

    member_cert = hello["cert"]
    expected_name = member_cert.get("name") if isinstance(member_cert, dict) else None
    if not expected_name or not verify_certificate(member_cert, state.founder_public_key, expected_name):
        log.warning("handshake from %s: certificate rejected", expected_name)
        return None
    log.info("handshake from %s: certificate OK (group %s)", expected_name, member_cert["group"])

    member_name = expected_name
    X_hex = hello["X"]

    y_priv = generate_p256_keypair()
    Y_hex = public_key_to_hex(y_priv.public_key())

    server_sig = _sign(state.private_key, ["hs-server", member_cert["group"], member_name, X_hex, Y_hex])
    send_json(conn, {"cert": state.certificate, "Y": Y_hex, "sig": server_sig})

    member_reply = recv_json(conn)
    if not isinstance(member_reply, dict) or "sig" not in member_reply:
        log.warning("handshake %s: malformed reply", member_name)
        return None

    member_public_key = serialization.load_pem_public_key(member_cert["public_key"].encode())
    transcript = ["hs-member", member_cert["group"], member_name, X_hex, Y_hex]
    if not _verify_sig(member_public_key, transcript, member_reply["sig"]):
        log.warning("handshake %s: signature verify FAILED", member_name)
        return None
    log.info("handshake %s: signature OK", member_name)

    shared_secret = y_priv.exchange(
        __import__("cryptography.hazmat.primitives.asymmetric.ec", fromlist=["ECDH"]).ECDH(),
        public_key_from_hex(X_hex),
    )
    member_to_server, server_to_member = derive_directional_keys(shared_secret, member_name, X_hex, Y_hex)
    channel = SecureChannel(send_key=server_to_member, receive_key=member_to_server)
    del y_priv, shared_secret
    return member_name, channel, member_cert


def _send_msg(conn, channel: SecureChannel, msg: dict) -> None:
    import json
    send_bytes(conn, channel.encrypt(json.dumps(msg, separators=(",", ":")).encode()))


def _parse_hex_int(msg: dict, key: str) -> int | None:
    """int(msg[key], 16), or None on anything malformed — never raises, so a
    client sending garbage gets a clean rejection, not a dead connection
    thread with a bare traceback."""
    try:
        return int(msg[key], 16)
    except (KeyError, TypeError, ValueError):
        return None


def _recv_msg(conn, channel: SecureChannel) -> dict | None:
    import json
    frame = recv_bytes(conn)
    if frame is None:
        return None
    plaintext = channel.decrypt(frame)
    return json.loads(plaintext.decode())


def handle_op_loop(conn, member_name: str, channel: SecureChannel, member_cert: dict,
                    state: ServerState, log) -> None:
    from .config import p, q, g
    member_public_key = serialization.load_pem_public_key(member_cert["public_key"].encode())
    authenticated = False
    pending_challenge = None
    pending_R = None
    pending_nonce = None

    while True:
        try:
            msg = _recv_msg(conn, channel)
        except ChannelError as exc:
            log.warning("%s: channel error, closing: %s", member_name, exc)
            return
        if msg is None:
            log.info("%s: connection closed", member_name)
            return
        op = msg.get("op")

        if op == "register":
            X_M = msg.get("X_M")
            valid_element = isinstance(X_M, int) and 1 < X_M < p and pow(X_M, q, p) == 1
            with state.lock:
                if valid_element and member_name not in state.registered_X_M:
                    state.registered_X_M[member_name] = X_M
                    state.last_sequence.setdefault(member_name, 0)
                    state.used_nonces.setdefault(member_name, set())
                    ok = True
                else:
                    ok = False
            log.info("register %s: %s", member_name, "accepted" if ok else "rejected (already registered)")
            _send_msg(conn, channel, {"op": "register-result", "ok": ok})

        elif op == "login-interactive":
            # R must be committed before e is minted, or the proof is forgeable
            # with no knowledge of x_M: pick e first and the client can compute
            # R = g^z * X_M^-e for any z it likes. Store R now, challenge after.
            R = _parse_hex_int(msg, "R")
            if R is None:
                log.warning("%s: login-interactive with malformed R", member_name)
                _send_msg(conn, channel, {"op": "error", "message": "malformed R"})
                continue
            pending_R = R
            pending_challenge = secrets.randbelow(2**128)
            _send_msg(conn, channel, {"op": "login-challenge", "e": format(pending_challenge, "x")})

        elif op == "login-proof":
            e = pending_challenge
            R = pending_R
            z = _parse_hex_int(msg, "z")
            X_M = state.registered_X_M.get(member_name)
            ok = (e is not None and R is not None and z is not None and X_M is not None
                  and verify_interactive_login(R, z, e, X_M, p, q, g))
            authenticated = authenticated or ok
            log.info("login %s (interactive): %s", member_name, "OK" if ok else "FAILED")
            _send_msg(conn, channel, {"op": "login-result", "ok": ok})
            pending_R = pending_challenge = None

        elif op == "login-noninteractive-start":
            pending_nonce = secrets.randbelow(2**128)
            _send_msg(conn, channel, {"op": "login-nonce", "N": format(pending_nonce, "x")})

        elif op == "login-noninteractive-proof":
            N = pending_nonce
            R = _parse_hex_int(msg, "R")
            z = _parse_hex_int(msg, "z")
            X_M = state.registered_X_M.get(member_name)
            ok = False
            if N is not None and R is not None and z is not None and X_M is not None:
                with state.lock:
                    ok = verify_noninteractive_login(
                        member_name, X_M, N, R, z, p, q, g, state.used_nonces[member_name])
            authenticated = authenticated or ok
            log.info("login %s (non-interactive): %s", member_name, "OK" if ok else "FAILED")
            _send_msg(conn, channel, {"op": "login-result", "ok": ok})

        elif op == "request":
            request = msg.get("request")
            if not isinstance(request, dict):
                request = {}
            if not authenticated:
                ok = False
            else:
                with state.lock:
                    last_seq = state.last_sequence.get(member_name, 0)
                    ok = verify_request(member_public_key, request, last_seq)
                    if ok:
                        state.last_sequence[member_name] = request["seq"]
            log.info("request %s seq %s %s: %s", member_name, request.get("seq"),
                      request.get("op"), "accepted" if ok else "rejected")
            _send_msg(conn, channel, {"op": "request-result", "ok": ok})

        else:
            log.warning("%s: unknown op %r", member_name, op)
            _send_msg(conn, channel, {"op": "error", "message": "unknown op"})


def handle_connection(conn: socket.socket, address, state: ServerState, log) -> None:
    conn.settimeout(SOCKET_TIMEOUT_SECONDS)
    try:
        result = do_handshake(conn, state, log)
        if result is None:
            return
        member_name, channel, member_cert = result
        handle_op_loop(conn, member_name, channel, member_cert, state, log)
    except (ProtocolError, OSError) as exc:
        log.info("connection from %s ended: %s", address, exc)
    finally:
        conn.close()


def serve_forever(state: ServerState, host: str, port: int, log) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((host, port))
        listener.listen()
        log.info("listening on %s:%d", host, port)
        while True:
            conn, address = listener.accept()
            log.info("accepted connection from %s", address)
            threading.Thread(target=handle_connection, args=(conn, address, state, log), daemon=True).start()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--name", default="server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(__import__("treasury.config", fromlist=["WEAKNESS_NAMES"]).WEAKNESS_NAMES))
    parser.add_argument("--private-key", default="runtime/data/server/private_key.pem")
    parser.add_argument("--certificate", default="runtime/data/server/certificate.json")
    parser.add_argument("--founder-pub", default="runtime/data/founder.pub")
    args = parser.parse_args()
    validate_group()
    log = get_logger(args.name)
    if args.weak:
        log.warning("weakness requested: %s (not yet wired into server.py)", args.weak)

    import json
    try:
        with open(args.private_key, "rb") as f:
            private_key = serialization.load_pem_private_key(f.read(), password=None)
        with open(args.certificate) as f:
            certificate = json.load(f)
        with open(args.founder_pub, "rb") as f:
            founder_public_key = serialization.load_pem_public_key(f.read())
    except FileNotFoundError as exc:
        log.error("missing key material (%s) — founder.py must issue the server's cert first", exc)
        raise SystemExit(1) from exc

    state = ServerState(private_key, certificate, founder_public_key)
    serve_forever(state, args.host, args.port, log)


if __name__ == "__main__":
    main()
