"""Treasury member: signed handshake, encrypted channel, login, signed requests
(Milestone 1), and the check of its own share of the vault key (Milestone 2).

One program, run as M1..M5:

    python -m treasury.member --name M1 --login both --spend 50 --reason pizza
    python -m treasury.member --name M1 --login interactive --share-check
    python -m treasury.member --name M1 --login interactive --open
    python -m treasury.member --name M3 --login interactive --send-share
"""
import argparse
import json
import os
import re
import socket
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from . import config, framing
from .certificates import PUBLIC_KEY_FILE, check_certificate, create_own_key_pair
from .channel import (
    ChannelError, SecureChannel, derive_directional_keys, generate_p256_keypair,
    public_key_from_hex, public_key_to_hex,
)
from .config import (
    GROUP, HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS,
    WEAKNESS_NAMES, program_dir, validate_group,
)
from .encoding import H, canonical_json, is_valid_element, sha256, short_sig
from .decryption import make_dec_share
from .founder import SHARE_FILE, verify_vault_signature
from .framing import ProtocolError, recv_json, send_json
from .logging_utils import get_logger
from .login import (
    make_interactive_commitment, make_interactive_response,
    make_noninteractive_response, register_login_secret,
)
from .requests import CONTROL_OPS, sign_request
from .sharing import vault_public_key, verification_key, verify_share
from .voting import encrypt_vote, sign_ballot

# p, q, g (founder role) and send_bytes/recv_bytes (server role) are not on
# develop yet, so they are looked up in their modules when they are used.
UNSIGNED_HANDSHAKE = "unsigned-handshake"
# Required for capture 1 but not (yet) listed in config.WEAKNESS_NAMES.
NO_ENCRYPTION = "no-encryption"
# Attack A5 (M2): d_i is sent without the proof T_1, T_2, z.
NO_PROOF = "no-proof"
# Attack A6 (M2): the share check g^(s_i) = h_i is skipped, so a bad share goes unnoticed.
NO_SHARE_CHECK = "no-share-check"
MEMBER_WEAKNESSES = {UNSIGNED_HANDSHAKE, NO_ENCRYPTION, NO_PROOF, NO_SHARE_CHECK}

CHALLENGE_BITS = 128
ELEMENT_HEX_DIGITS = 512  # a group element mod the 2048-bit p
_LOWER_HEX = re.compile(r"[0-9a-f]+")


class MemberError(Exception):
    """The server's behaviour is unacceptable; the connection is closed."""


class HandshakeError(MemberError):
    """The server could not be authenticated."""


def short(value: int | str) -> str:
    """First 8 hex digits of a value, for the logs."""
    return (value if isinstance(value, str) else format(value, "x"))[:8]


def describe(value) -> str:
    """A short, safe picture of something the server sent, for the logs."""
    try:
        return repr(value)[:200]
    except RecursionError:
        return "a deeply nested value"


def rejection_reason(reply: dict) -> str:
    """Why the server refused a share or ballot, as it says in its reply; only text
    that fits on one log line is shown."""
    reason = reply.get("reason")
    if isinstance(reason, str) and reason and reason.isprintable():
        return reason[:200]
    return "the server gave no reason"


def receive_json(sock: socket.socket):
    """recv_json, with replies that json cannot load (too deeply nested, or a
    number with thousands of digits) reported as the server's fault."""
    try:
        return recv_json(sock)
    except (RecursionError, ValueError) as exc:
        raise MemberError("server sent a frame that is not acceptable JSON") from exc


def parse_hex(message: dict, key: str, max_bits: int) -> int:
    """Read a lowercase-hex integer field of at most max_bits bits."""
    text = message.get(key)
    if not isinstance(text, str) or len(text) > max_bits or not _LOWER_HEX.fullmatch(text):
        raise MemberError(f"server sent a malformed {key}")
    value = int(text, 16)
    if value.bit_length() > max_bits:
        raise MemberError(f"server sent a {key} longer than {max_bits} bits")
    return value


# --- key material and persistent state ---------------------------------------

@dataclass
class Identity:
    """This member's own key and certificate, and the founder's public key."""
    name: str
    private_key: ec.EllipticCurvePrivateKey
    certificate: dict
    founder_public_key: ec.EllipticCurvePublicKey


def load_identity(name: str, private_key: Path, certificate: Path, founder_pub: Path) -> Identity:
    return Identity(
        name=name,
        private_key=serialization.load_pem_private_key(private_key.read_bytes(), password=None),
        certificate=json.loads(certificate.read_text(encoding="utf-8")),
        founder_public_key=serialization.load_pem_public_key(founder_pub.read_bytes()),
    )


REPLACE_ATTEMPTS = 10
REPLACE_WAIT_SECONDS = 0.05


def _write_private(path: Path, value: dict) -> None:
    """Atomically replace path, readable by the owner only (where supported)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp.secret")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(value, handle)
        handle.flush()
        os.fsync(handle.fileno())
    _replace_with_retry(temporary, path)


def _replace_with_retry(source: Path, target: Path) -> None:
    """os.replace, trying again for about half a second: on Windows it fails with
    PermissionError while another process briefly holds one of the files open."""
    for attempt in range(1, REPLACE_ATTEMPTS + 1):
        try:
            os.replace(source, target)
            return
        except PermissionError:
            if attempt == REPLACE_ATTEMPTS:
                raise
            time.sleep(REPLACE_WAIT_SECONDS)


@dataclass
class Share:
    """This member's share s_i = f(i) of the vault key, from the founder's file."""
    index: int
    value: int


def member_index(name: str) -> int:
    """i for member Mi."""
    match = re.fullmatch(r"M([1-9][0-9]*)", name)
    if match is None:
        raise ValueError(f"{name!r} is not a member name")
    return int(match.group(1))


def load_share(path: Path, name: str) -> Share:
    """Read the share file founder.py wrote for this member (runtime/<name>/share.json):
    {"group", "index", "name", "share": lowercase hex}. The file must be this
    member's own: its group, name and index are checked."""
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path} does not hold a share")
    index = member_index(name)
    if value.get("group") != GROUP:
        raise ValueError(f"{path} is for group {value.get('group')!r}, not {GROUP}")
    if value.get("name") != name or value.get("index") != index:
        raise ValueError(f"{path} is the share of {value.get('name')!r}, not {name}")
    share = value.get("share")
    if not isinstance(share, str) or not _LOWER_HEX.fullmatch(share):
        raise ValueError(f"{path} does not hold the share as lowercase hex")
    return Share(index=index, value=int(share, 16))


class MemberStore:
    """The member's private files: login.secret (x_M) and member_state.json
    (whether registration succeeded, the last request number used, and whether
    the member refuses to take part in openings because its share check failed)."""

    def __init__(self, directory: Path, name: str):
        self.name = name
        self._secret_path = directory / "login.secret"
        self._state_path = directory / "member_state.json"
        self._state = {"registered": False, "seq": 0, "refuses_openings": False}
        if self._state_path.exists():
            self._state.update(json.loads(self._state_path.read_text(encoding="utf-8")))
        self.x_M, self.X_M = self._load_or_create_secret()

    def _load_or_create_secret(self) -> tuple[int, int]:
        if self._secret_path.exists():
            x_M = int(json.loads(self._secret_path.read_text(encoding="utf-8"))["x_M"], 16)
            if not 0 < x_M < config.q:
                raise ValueError(f"{self._secret_path} does not hold a login secret in Z_q")
            return x_M, pow(config.g, x_M, config.p)
        x_M, X_M = register_login_secret(self.name, config.p, config.q, config.g)
        # Saved before X_M is ever sent: the server keeps the first X_M it
        # sees, so losing x_M after registering would lock this member out.
        _write_private(self._secret_path, {"x_M": format(x_M, "x")})
        return x_M, X_M

    @property
    def registered(self) -> bool:
        return self._state["registered"]

    def set_registered(self, value: bool) -> None:
        if self._state["registered"] != value:
            self._state["registered"] = value
            _write_private(self._state_path, self._state)

    def next_seq(self) -> int:
        """Reserve the next request number. Persisted before it is used, so a
        crash can skip a number but never repeat one."""
        self._state["seq"] += 1
        _write_private(self._state_path, self._state)
        return self._state["seq"]

    @property
    def refuses_openings(self) -> bool:
        """True once a share check failed: the member then takes no part in any opening."""
        return self._state["refuses_openings"] is True

    def refuse_openings(self) -> None:
        if not self.refuses_openings:
            self._state["refuses_openings"] = True
            _write_private(self._state_path, self._state)


# --- handshake ---------------------------------------------------------------

def _sign(private_key, transcript: list) -> str:
    return private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256())).hex()


def _signature_ok(public_key, transcript: list, signature_hex) -> bool:
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(transcript),
                          ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, TypeError, ValueError):
        return False


def _certificate_check(certificate, founder_public_key, expected_name: str) -> tuple[bool, str]:
    """(accepted, reason); the reason names the values involved, for the log."""
    try:
        return check_certificate(certificate, founder_public_key, expected_name)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False, "malformed certificate"  # wrong types inside the certificate


def _wire_short(value) -> str:
    """First 8 hex digits of a value from the wire; anything that is not hex is
    shown with repr, so it cannot break or fake a log line."""
    if not isinstance(value, str):
        return type(value).__name__
    return value[:8] if _LOWER_HEX.fullmatch(value[:8]) else repr(value[:8])


def do_handshake(sock: socket.socket, identity: Identity, log, weak: str | None = None) -> SecureChannel:
    """Run the member's side of the handshake; return the encrypted channel.

    Raises HandshakeError on any failure; the caller closes the connection.
    """
    name = identity.name
    x = generate_p256_keypair()  # fresh for every connection
    try:
        X_hex = public_key_to_hex(x.public_key())
        send_json(sock, {"cert": identity.certificate, "X": X_hex})
        sent = identity.certificate
        sent_group = sent.get("group") if isinstance(sent, dict) else None
        if not (isinstance(sent_group, str) and sent_group.isprintable()):
            sent_group = describe(sent_group)
        log.info("handshake: sent certificate (group %s) and X=%s", sent_group, short(X_hex))

        try:
            reply = receive_json(sock)
        except MemberError as exc:
            raise HandshakeError(str(exc)) from exc
        if reply is None:
            raise HandshakeError("server closed the connection: our certificate was refused")
        if not isinstance(reply, dict):
            raise HandshakeError("malformed server reply")

        certificate, Y_hex = reply.get("cert"), reply.get("Y")
        cert_sig = certificate.get("sig") if isinstance(certificate, dict) else None
        accepted, reason = _certificate_check(certificate, identity.founder_public_key, "server")
        if not accepted:
            raise HandshakeError(f"server certificate REJECTED: {reason[:200]!r} "
                                 f"sig={short_sig(cert_sig)}")
        log.info("handshake: server certificate OK (group %s) founder sig=%s",
                 certificate["group"], short_sig(cert_sig))

        try:
            Y = public_key_from_hex(Y_hex)
        except (TypeError, ValueError) as exc:
            raise HandshakeError(f"Y={_wire_short(Y_hex)} is not a point on P-256") from exc

        if weak == UNSIGNED_HANDSHAKE:
            log.warning("handshake: Y=%s accepted WITHOUT a server signature (weak)", short(Y_hex))
            member_signature = ""
        else:
            server_key = serialization.load_pem_public_key(certificate["public_key"].encode())
            signature = reply.get("sig")
            if not _signature_ok(server_key, ["hs-server", GROUP, name, X_hex, Y_hex], signature):
                raise HandshakeError(
                    f"server signature {'INVALID' if signature else 'MISSING'}: "
                    f"X={short(X_hex)} Y={short(Y_hex)}"
                    + (f" sig={short_sig(signature)}" if signature else ""))
            log.info("handshake: server signature OK: X=%s Y=%s sig=%s",
                     short(X_hex), short(Y_hex), short_sig(signature))
            member_signature = _sign(identity.private_key,
                                     ["hs-member", GROUP, name, X_hex, Y_hex])

        send_json(sock, {"sig": member_signature})
        log.info("handshake: sent our signature sig=%s", short_sig(member_signature) or "(none)")

        member_to_server, server_to_member = derive_directional_keys(
            x.exchange(ec.ECDH(), Y), name, X_hex, Y_hex)
        return SecureChannel(send_key=member_to_server, receive_key=server_to_member)
    finally:
        del x  # nothing later needs it; erase it before any request is sent


# --- client ------------------------------------------------------------------

class MemberClient:
    """One connection to the treasury server. Use as a context manager."""

    def __init__(self, identity: Identity, store: MemberStore, host: str, port: int,
                 log, weak: str | None = None):
        self.identity = identity
        self.store = store
        self.host = host
        self.port = port
        self.log = log
        self.weak = weak
        self.cheat = False  # attack A5: send d_i * g instead of d_i (--cheat <our name>)
        self.sock: socket.socket | None = None
        self.channel: SecureChannel | None = None

    def __enter__(self) -> "MemberClient":
        self.connect()
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def connect(self) -> None:
        self.sock = socket.create_connection((self.host, self.port), timeout=SOCKET_TIMEOUT_SECONDS)
        self.log.info("connected to %s:%d", self.host, self.port)
        try:
            self.channel = do_handshake(self.sock, self.identity, self.log, self.weak)
        except BaseException:
            self.close()
            raise
        if self.weak == NO_ENCRYPTION:
            self.log.warning("channel: frames are sent as PLAIN JSON (weak)")
        else:
            self.log.info("channel: session keys derived, AES-256-GCM on")

    def close(self) -> None:
        self.channel = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None
            self.log.info("connection closed")

    def _send(self, message: dict) -> None:
        if self.weak == NO_ENCRYPTION:
            send_json(self.sock, message)
        else:
            payload = json.dumps(message, separators=(",", ":")).encode()
            framing.send_bytes(self.sock, self.channel.encrypt(payload))

    def _receive(self, expected_op: str) -> dict:
        if self.weak == NO_ENCRYPTION:
            message = receive_json(self.sock)
        else:
            frame = framing.recv_bytes(self.sock)
            try:
                message = None if frame is None else json.loads(self.channel.decrypt(frame))
            except (RecursionError, ValueError) as exc:
                raise MemberError("server sent a frame that is not JSON") from exc
        if message is None:
            raise MemberError("server closed the connection")
        if not isinstance(message, dict) or message.get("op") != expected_op:
            raise MemberError(f"expected {expected_op}, server sent {describe(message)}")
        return message

    def _exchange(self, message: dict, expected_op: str) -> dict:
        """Send one message and wait for its reply. Any failure closes the
        connection, so a half-finished exchange is never continued."""
        if self.sock is None:
            raise MemberError("not connected")
        try:
            self._send(message)
            return self._receive(expected_op)
        except (MemberError, ChannelError, ProtocolError, OSError):
            self.close()
            raise

    def register(self) -> bool:
        """Send X_M. The server keeps the first X_M it receives for a name."""
        X_M = self.store.X_M
        result = self._exchange({"op": "register", "X_M": format(X_M, "x")}, "register-result")
        ok = result.get("ok") is True
        if ok:
            self.store.set_registered(True)
        self.log.info("register %s: X_M=%s %s", self.identity.name, short(X_M),
                      "accepted" if ok else "refused (server already has an X_M)")
        return ok

    def login_interactive(self) -> bool:
        k, R = make_interactive_commitment(config.p, config.q, config.g)
        self.log.info("login (interactive): sending R=%s", short(R))
        challenge = self._exchange({"op": "login-interactive", "R": format(R, "x")},
                                   "login-challenge")
        e = self._parse_or_close(challenge, "e")
        z = make_interactive_response(self.store.x_M, k, e, config.q)
        del k  # one response per k
        result = self._exchange({"op": "login-proof", "z": format(z, "x")}, "login-result")
        return self._login_done("interactive", f"R={short(R)} e={short(e)} z={short(z)}", result)

    def login_noninteractive(self) -> bool:
        reply = self._exchange({"op": "login-noninteractive-start"}, "login-nonce")
        N = self._parse_or_close(reply, "N")
        name, X_M = self.identity.name, self.store.X_M
        R, z = make_noninteractive_response(name, self.store.x_M, X_M, N,
                                           config.p, config.q, config.g)
        e = H("login", name, X_M, R, N, q=config.q)
        result = self._exchange({"op": "login-noninteractive-proof",
                                 "R": format(R, "x"), "z": format(z, "x")}, "login-result")
        return self._login_done("non-interactive",
                                f"N={short(N)} R={short(R)} e={short(e)} z={short(z)}", result)

    def send_request(self, op: str, body: dict) -> bool:
        """Sign and send one request; True if the server accepted it."""
        result = self._signed_request(op, body, "request-result")
        ok = result.get("ok") is True
        self.log.info("request %s seq %d %s: %s by the server", self.identity.name,
                      self._last_seq, op, "accepted" if ok else "REJECTED")
        return ok

    def _signed_request(self, op: str, body: dict, expected_op: str) -> dict:
        """Sign one request ({op, seq, body, sig}), send it, return the reply."""
        if op in CONTROL_OPS:
            raise MemberError(f"op {op!r} is reserved for a control message, not a request")
        seq = self._last_seq = self.store.next_seq()
        request = sign_request(self.identity.private_key, GROUP, self.identity.name, seq, op, body)
        self.log.info("request %s seq %d %s %s: sending, sig=%s", self.identity.name, seq, op,
                      json.dumps(body), short_sig(request["sig"]))
        return self._exchange(request, expected_op)

    # --- Milestone 2: the share check ----------------------------------------

    def get_commitments(self) -> tuple[int, int, list[int]]:
        """Fetch (t, n, [C_0, ..., C_(t-1)]) with a signed get-commitments request
        and check the founder's signature over ["commitments", GROUP, t, n, C]
        with founder.pub. Raises MemberError if they are missing or not the founder's."""
        reply = self._signed_request("get-commitments", {}, "commitments")
        name = self.identity.name
        if reply.get("ok") is False:
            raise MemberError("the server has no commitments (or refused the request)")
        t, n, values, sig = reply.get("t"), reply.get("n"), reply.get("C"), reply.get("sig")
        well_formed = (type(t) is int and type(n) is int and 1 <= t <= n
                       and isinstance(values, list) and len(values) == t
                       and all(isinstance(c, str) and _LOWER_HEX.fullmatch(c)
                               and not c.startswith("0") and len(c) <= ELEMENT_HEX_DIGITS
                               for c in values)
                       and isinstance(sig, str))
        if not well_formed:
            self.close()
            raise MemberError(f"server sent malformed commitments: {describe(reply)}")
        if not _signature_ok(self.identity.founder_public_key,
                             ["commitments", GROUP, t, n, values], sig):
            self.close()
            raise MemberError(f"the founder's signature on the commitments is INVALID: "
                              f"sig={short_sig(sig)}")
        self.log.info("commitments %s: received t=%d n=%d C=[%s], founder signature OK sig=%s",
                      name, t, n, " ".join(short(c) for c in values), short_sig(sig))
        return t, n, [int(c, 16) for c in values]

    def check_share(self, share: Share) -> bool:
        """g^(s_i) = h_i = C_0 * C_1^i * ... * C_(t-1)^(i^(t-1)) mod p (M2 build 3).
        If it fails: send a signed complaint and refuse to take part in any opening.
        Returns True if the share is good.

        Under --weak no-share-check (attack A6) verify_share is not called: only h_i is
        computed (the proof of a decryption share needs it), and True is returned."""
        t, n, commitments = self.get_commitments()
        i, p, q, g = share.index, config.p, config.q, config.g
        if self.weak == NO_SHARE_CHECK:
            self.h_i = verification_key(i, commitments, p, q)
            self.log.warning("share check %s: SKIPPED (weak no-share-check): s_%d is used "
                             "without comparing g^s_%d with h_%d=%s (t=%d n=%d)",
                             self.identity.name, i, i, i, short(self.h_i), t, n)
            return True
        ok = i <= n and verify_share(share.value, i, commitments, p, q, g)
        g_s = pow(g, share.value, p)
        h_i = verification_key(i, commitments, p, q)
        self.log.info("share check %s: g^s_%d=%s h_%d=%s (t=%d n=%d) g^(s_%d) = h_%d: %s",
                      self.identity.name, i, short(g_s), i, short(h_i), t, n, i, i,
                      "OK" if ok else "FAILED")
        if ok:
            self.h_i = h_i  # the verification key the proof of a decryption share uses
            return True
        self.store.refuse_openings()  # recorded first: the refusal holds even if the complaint is lost
        complained = self.send_request("complaint", {})
        self.log.error("share check %s FAILED: complaint %s; %s refuses to take part in any opening",
                       self.identity.name, "sent and accepted" if complained else "REJECTED by the server",
                       self.identity.name)
        return False

    # --- Milestone 2: asking for the vault to be opened ----------------------

    def request_opening(self) -> bool:
        """Send the signed request to open the vault (M2 build 5): the op "open" with an
        empty body, signed over ["request", GROUP, name, seq, "open", {}] with the next
        seq. True if the server accepted it and started a new opening.

        A member whose share check failed refuses to take part, so it sends nothing."""
        name = self.identity.name
        if self.store.refuses_openings:
            self.log.error("open %s: not sent: %s refuses to take part in any opening "
                           "(its share check failed)", name, name)
            return False
        ok = self.send_request("open", {})
        self.log.info("open %s: signed request to open the vault, seq %d -> %s", name,
                      self._last_seq, "ACCEPTED, the server started a new opening" if ok else
                      "REJECTED (not logged in, or no vault or commitments on the server)")
        return ok

    # --- Milestone 2: sending our decryption share ---------------------------

    def get_vault_c1(self) -> int:
        """Fetch the vault with a signed get-vault request and return its c_1, after
        checking the founder's signature over ["vault", GROUP, c1, c2, SHA-256(file)].
        Without that check a dishonest server could hand us any c_1 to decrypt."""
        vault = self._signed_request("get-vault", {}, "vault")
        if vault.get("ok") is False:
            raise MemberError("the server has no vault (or refused the request)")
        try:
            c1, c2, sig = vault["c1"], vault["c2"], vault["sig"]
            encrypted_file = bytes.fromhex(vault["file"])
        except (KeyError, TypeError, ValueError) as exc:
            self.close()
            raise MemberError(f"server sent a malformed vault: {describe(vault)}") from exc
        if not verify_vault_signature(self.identity.founder_public_key, c1, c2,
                                      encrypted_file, sig):
            self.close()
            raise MemberError(f"the founder's signature on the vault is INVALID: sig={short_sig(sig)}")
        self.log.info("vault %s: received c1=%s c2=%s, founder signature OK sig=%s",
                      self.identity.name, short(c1), short(c2), short_sig(sig))
        return parse_hex(vault, "c1", 4 * ELEMENT_HEX_DIGITS)

    def send_decryption_share(self, share: Share) -> bool:
        """Agree to the opening (M2 build 5): send d_i = c_1^(s_i) mod p with the proof
        T_1, T_2, z made by make_dec_share (M2-05), as the signed request
        "decryption-share" with body {d, T1, T2, z} in lowercase hex (e is not sent).

        The share is checked first (M2-19), which also gives h_i. A member whose share
        check failed refuses to take part and sends nothing. True if the server
        accepted the share (its proof checked out and it was stored)."""
        name, i = self.identity.name, share.index
        if self.store.refuses_openings:
            self.log.error("decryption share %s: not sent: %s refuses to take part in any "
                           "opening (its share check failed)", name, name)
            return False
        if not self.check_share(share):
            return False
        c1 = self.get_vault_c1()
        if self.weak == NO_PROOF:
            return self._send_share_without_proof(share, c1)
        try:
            body = make_dec_share(i, share.value, c1, self.h_i)
        except ValueError as exc:  # c1 is not a group element
            self.close()
            raise MemberError(str(exc)) from exc
        if self.cheat:  # the proof was made for the true d_i, so it no longer fits
            body["d"] = format(self._cheat(int(body["d"], 16)), "x")
        reply = self._signed_request("decryption-share", body, "request-result")
        ok = reply.get("ok") is True
        self.log.info("decryption share %s: c1=%s h_%d=%s d=%s T1=%s T2=%s z=%s -> %s", name,
                      short(c1), i, short(self.h_i), short(body["d"]), short(body["T1"]),
                      short(body["T2"]), short(body["z"]),
                      "ACCEPTED, proof OK and stored" if ok else
                      f"REJECTED ({rejection_reason(reply)})")
        return ok

    def _send_share_without_proof(self, share: Share, c1: int) -> bool:
        """Weak mode no-proof (attack A5): send only d_i = c_1^(s_i) mod p, body {d}."""
        name, i = self.identity.name, share.index
        if not is_valid_element(c1):
            self.close()
            raise MemberError("c1 is not a group element")
        d = pow(c1, share.value, config.p)
        if self.cheat:
            d = self._cheat(d)
        body = {"d": format(d, "x")}
        self.log.warning("decryption share %s: weak no-proof: d=%s sent WITHOUT a proof "
                         "(no T1, T2, z)", name, short(d))
        ok = self._signed_request("decryption-share", body, "request-result").get("ok") is True
        self.log.info("decryption share %s: c1=%s h_%d=%s d=%s, no proof -> %s", name,
                      short(c1), i, short(self.h_i), short(d),
                      "ACCEPTED and stored" if ok else
                      "REJECTED (no opening active, already sent, or the server wants a proof)")
        return ok

    def _cheat(self, d: int) -> int:
        """Attack A5: the value sent in place of d_i = c_1^(s_i) is d_i * g mod p."""
        wrong = d * config.g % config.p
        self.log.warning("decryption share %s: CHEATING (--cheat): sending d=%s = d_%s * g "
                         "instead of the true d_%s=%s", self.identity.name, short(wrong),
                         self.identity.name[1:], self.identity.name[1:], short(d))
        return wrong

        # --- Milestone 3: encrypted yes/no ballot --------------------------------

    def cast_ballot(self, vote_number: int, choice: str | int) -> bool:
        """Encrypt choice ('yes'/'no' or 1/0) under the vault public key h = C_0,
        sign the ballot transcript, and send it as a signed 'ballot' request.
        Never logs the vote choice or randomness r."""
        if choice == "yes" or (type(choice) is int and choice == 1):
            v = 1
        elif choice == "no" or (type(choice) is int and choice == 0):
            v = 0
        else:
            raise ValueError("choice must be 'yes' or 'no' (0 or 1)")
        if type(vote_number) is not int or vote_number < 0:
            raise ValueError("vote_number must be a non-negative integer")

        _, _, commitments = self.get_commitments()
        h = vault_public_key(commitments)
        c1, c2 = encrypt_vote(v, h, config.p, config.q, config.g)
        c1_hex, c2_hex = format(c1, "x"), format(c2, "x")
        ballot_sig = sign_ballot(
            self.identity.private_key, GROUP, self.identity.name,
            vote_number, c1_hex, c2_hex,
        )
        body = {
            "vote": vote_number,
            "c1": c1_hex,
            "c2": c2_hex,
            "ballot_sig": ballot_sig,
        }
        reply = self._signed_request("ballot", body, "request-result")
        ok = reply.get("ok") is True
        self.log.info("ballot %s: vote=%d c1=%s c2=%s ballot_sig=%s -> %s",
                      self.identity.name, vote_number, short(c1_hex), short(c2_hex),
                      short_sig(ballot_sig),
                      "ACCEPTED" if ok else f"REJECTED ({rejection_reason(reply)})")
        return ok
    
    def get_tally(self) -> tuple[int, int, int]:
        """Fetch the current vote's tally with a signed get-tally request:
        (vote number, C_1, C_2). C_1 and C_2 are the products of all n ballots."""
        tally = self._signed_request("get-tally", {}, "tally")
        if tally.get("ok") is False:
            raise MemberError("the server has no tally yet (no vote open, or not all n "
                              "members have voted)")
        number = tally.get("vote")
        if type(number) is not int or number < 0:
            self.close()
            raise MemberError(f"server sent a malformed tally: {describe(tally)}")
        C1 = parse_hex(tally, "C1", 4 * ELEMENT_HEX_DIGITS)
        C2 = parse_hex(tally, "C2", 4 * ELEMENT_HEX_DIGITS)
        self.log.info("tally %s: received vote=%d C1=%s C2=%s", self.identity.name, number,
                      short(C1), short(C2))
        return number, C1, C2

    def send_tally_share(self, share: Share) -> bool:
        """Milestone 3: take part in decrypting the tally, exactly as in opening the
        vault (M2): d_i = C_1^(s_i) mod p with the proof T_1, T_2, z (make_dec_share),
        sent as the signed request "tally-share" with body {vote, d, T1, T2, z}.

        A member whose share check failed refuses and sends nothing. True if the
        server accepted the share (its proof checked out and it was stored)."""
        name, i = self.identity.name, share.index
        if self.store.refuses_openings:
            self.log.error("tally share %s: not sent: %s refuses to take part in any "
                           "decryption (its share check failed)", name, name)
            return False
        if not self.check_share(share):
            return False
        number, C1, _ = self.get_tally()
        try:
            proof = make_dec_share(i, share.value, C1, self.h_i)
        except ValueError as exc:  # C1 is not a group element
            self.close()
            raise MemberError(str(exc)) from exc
        body = {"vote": number, **proof}
        reply = self._signed_request("tally-share", body, "request-result")
        ok = reply.get("ok") is True
        self.log.info("tally share %s: vote=%d C1=%s h_%d=%s d=%s T1=%s T2=%s z=%s -> %s",
                      name, number, short(C1), i, short(self.h_i), short(proof["d"]),
                      short(proof["T1"]), short(proof["T2"]), short(proof["z"]),
                      "ACCEPTED, proof OK and stored" if ok else
                      f"REJECTED ({rejection_reason(reply)})")
        return ok

    def _parse_or_close(self, message: dict, key: str) -> int:
        try:
            return parse_hex(message, key, CHALLENGE_BITS)
        except MemberError:
            self.close()
            raise

    def _login_done(self, mode: str, values: str, result: dict) -> bool:
        ok = result.get("ok") is True
        if ok:
            self.store.set_registered(True)
        self.log.info("login %s (%s): %s g^z = R*X^e: %s", self.identity.name, mode, values,
                      "OK" if ok else "FAILED")
        if not ok:
            self.log.error("if the server has no X_M for us (its folder was deleted), "
                           "run again with --register")
        return ok


# --- command line ------------------------------------------------------------

def positive_int(text: str) -> int:
    value = int(text)
    if value <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return value

def non_negative_int(text: str) -> int:
    value = int(text)
    if value < 0:
        raise argparse.ArgumentTypeError("must be non-negative")
    return value

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Treasury member")
    parser.add_argument("--name", default="M1",
                        help="member name Mi for any i from 1 to n, e.g. M1 or M7 (n is not fixed: "
                             "the member learns t and n from the founder's signed commitments)")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES | MEMBER_WEAKNESSES))
    parser.add_argument("--login", choices=["interactive", "noninteractive", "both", "none"],
                        default="both")
    parser.add_argument("--register", action="store_true",
                        help="send X_M again (the server keeps the first X_M it got for this name)")
    parser.add_argument("--spend", type=positive_int, metavar="AMOUNT", help="send a spend request")
    parser.add_argument("--reason", default="", help="reason for --spend")
    parser.add_argument("--vote", type=non_negative_int, metavar="NUMBER",
                        help="Milestone 3: cast a signed encrypted ballot for vote NUMBER "
                             "(use with --choice yes|no)")
    parser.add_argument("--tally", action="store_true",
                        help="Milestone 3: once all n members have voted, send our share of "
                             "the tally d_i = C_1^(s_i) with its proof")
    parser.add_argument("--choice", choices=["yes", "no"],
                        help="Milestone 3: ballot choice for --vote (yes or no)")
    # Defaults are where founder.py puts this member's files: runtime/<name>/
    parser.add_argument("--private-key", type=Path, help="default: runtime/<name>/private_key.pem")
    parser.add_argument("--certificate", type=Path, help="default: runtime/<name>/cert.json")
    parser.add_argument("--founder-pub", type=Path, help="default: runtime/<name>/founder.pub")
    parser.add_argument("--share-check", action="store_true",
                        help="after login, fetch the founder's commitments and check our share "
                             "g^(s_i) = h_i; if it fails, complain and refuse to take part in openings")
    parser.add_argument("--share-file", type=Path, help=f"default: runtime/<name>/{SHARE_FILE}")
    parser.add_argument("--open", action="store_true",
                        help="after login, send a signed request to open the vault")
    parser.add_argument("--send-share", action="store_true",
                        help="agree to the running opening: check our share, then send "
                             "d_i = c_1^(s_i) with its proof (d_i alone under --weak no-proof; "
                             "running with this option is how the member agrees)")
    parser.add_argument("--cheat", metavar="NAME",
                        help="attack A5 demo: if NAME is this member (e.g. --cheat M3 with "
                             "--name M3), --send-share sends d_i * g mod p instead of d_i")
    parser.add_argument("--keygen", action="store_true",
                        help="create this member's own P-256 key pair in runtime/<name>/ and exit "
                             "(you run this yourself before the founder run; the founder then reads the public key and issues the certificate)")
    return parser


def run(client: MemberClient, args: argparse.Namespace, share: Share | None = None) -> bool:
    """Everything one invocation does on its connection; True if all accepted."""
    if args.register or not client.store.registered:
        client.register()  # if refused, the login below shows whether our X_M is the stored one
    if args.login in ("interactive", "both") and not client.login_interactive():
        return False
    if args.login in ("noninteractive", "both") and not client.login_noninteractive():
        return False
    send_share = getattr(args, "send_share", False)
    # --send-share checks the share itself, so it is not checked twice.
    if getattr(args, "share_check", False) and not send_share and not client.check_share(share):
        return False
    if getattr(args, "open", False) and not client.request_opening():
        return False
    if send_share and not client.send_decryption_share(share):
        return False
    if args.spend is not None and not client.send_request(
            "spend", {"amount": args.spend, "reason": args.reason}):
        return False
    if getattr(args, "vote", None) is not None and not client.cast_ballot(args.vote, args.choice):
        return False
    if getattr(args, "tally", False) and not client.send_tally_share(share):
        return False
    return True


def create_key_pair(directory: Path, log) -> None:
    """The member creates its own key pair; only the public key is shown."""
    public_pem = create_own_key_pair(directory)
    log.info("created own P-256 key pair, public key hash %s (private key stays in %s; "
             "public key written to %s for the founder)", short(sha256(public_pem.encode()).hex()),
             directory, directory / PUBLIC_KEY_FILE)


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    if not re.fullmatch(r"M[1-9][0-9]*", args.name):
        parser.error("--name must be M1, M2, ...")
    if args.cheat is not None and args.cheat != args.name:
        parser.error(f"--cheat {args.cheat} names another member: only the member that cheats "
                     f"gets it (--name {args.cheat} --cheat {args.cheat})")
    if (args.vote is None) != (args.choice is None):
        parser.error("--vote and --choice must be given together")
    validate_group()
    log = get_logger(args.name)
    if args.weak in MEMBER_WEAKNESSES:
        log.warning("WEAK MODE: %s", args.weak)
    elif args.weak:
        log.warning("weakness %s has no effect in member.py (Milestone 1)", args.weak)

    directory = program_dir(args.name)
    if args.keygen:
        create_key_pair(directory, log)
        return
    try:
        identity = load_identity(args.name,
                                 args.private_key or directory / "private_key.pem",
                                 args.certificate or directory / "cert.json",
                                 args.founder_pub or directory / "founder.pub")
        store = MemberStore(directory, args.name)
    except (OSError, ValueError, KeyError, TypeError) as exc:
        log.error("cannot load key material (%s); the founder must issue it first", exc)
        raise SystemExit(1) from exc
    share = None
    if args.share_check or args.send_share or args.tally:
        try:
            share = load_share(args.share_file or directory / SHARE_FILE, args.name)
        except (OSError, ValueError) as exc:
            log.error("cannot load our share (%s); the founder must run --vault first", exc)
            raise SystemExit(1) from exc

    try:
        with MemberClient(identity, store, args.host, args.port, log, args.weak) as client:
            client.cheat = args.cheat == args.name
            ok = run(client, args, share)
    except HandshakeError as exc:
        log.error("handshake FAILED: %s", exc)
        raise SystemExit(1) from exc
    except (MemberError, ChannelError, ProtocolError, OSError) as exc:
        log.error("%s", exc)
        raise SystemExit(1) from exc
    if not ok:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
