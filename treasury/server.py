"""Treasury server: signed handshake, encrypted channel, login, signed requests
(Milestone 1), the founder's signed commitments and vault, and the members'
requests to open the vault with their decryption shares (Milestone 2).

    python -m treasury.server [--weak unsigned-handshake|no-proof|no-encryption]

One thread per connection. The first frame decides what the connection is:

- A frame whose "op" is an upload op starts a founder upload connection: no
  handshake, no encryption. The founder has no certificate; each upload is
  authenticated by the founder's signature on it. Nothing else can be done there.
- Anything else must start a member's handshake. It runs once, and then the server
  answers encrypted messages until the member hangs up or sends something bad.
"""
import argparse
import json
import os
import re
import secrets
import socket
import threading
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .certificates import PUBLIC_KEY_FILE, check_certificate, create_own_key_pair
from .channel import (
    ChannelError, SecureChannel, derive_directional_keys, generate_p256_keypair,
    public_key_from_hex, public_key_to_hex,
)
from .config import (
    GROUP, HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS, WEAKNESS_NAMES, G, P, Q,
    program_dir, validate_group,
)
from .encoding import H, canonical_json, is_valid_element, sha256, short, short_sig
from .decryption import combine, verify_dec_share
from .framing import ProtocolError, recv_bytes, recv_json, send_bytes, send_json
from .logging_utils import get_logger
from .login import verify_interactive_login, verify_noninteractive_login
from .requests import request_problem
from .sharing import verification_key
from .vault import open_vault
from .voting import verify_ballot

# The weaknesses that change what the server does (config.WEAKNESS_NAMES has the rest).
# "no-encryption" is not in config.WEAKNESS_NAMES (member.py has the same extra flag).
NO_ENCRYPTION = "no-encryption"
REGISTRATIONS_FILE = "registered.json"   # in the server's folder: name -> X_M
NO_PROOF = "no-proof"   # attack A5: a decryption share is d alone and is not checked
SERVER_WEAKNESSES = {"unsigned-handshake", NO_ENCRYPTION, NO_PROOF}

MEMBER_NAME = re.compile(r"M[1-9][0-9]*")
UPLOAD_OPS = {"upload-commitments", "upload-vault"}
# Signed requests that are answered with stored data: request op -> reply op.
FETCH_REPLIES = {"get-commitments": "commitments", "get-vault": "vault", "get-tally": "tally"}
SHARE_KEYS = ("d", "T1", "T2", "z")   # the body of a decryption-share request
TALLY_SHARE_KEYS = {"vote", *SHARE_KEYS}   # the body of a tally-share request
PASS_THRESHOLD = 3   # M3: "the request passes if T is at least 3"
BALLOT_KEYS = {"vote", "c1", "c2", "ballot_sig"}   # the body of a ballot request
LOWER_HEX = re.compile(r"[0-9a-f]+")
ELEMENT_HEX_DIGITS = (P.bit_length() + 3) // 4   # longest R or z that can be valid


class HandshakeError(Exception):
    """The peer could not be authenticated; the connection is closed."""


def op_of(message) -> str:
    """The op of a message for the log: cut short and shown with repr, so a huge value
    or a newline sent by a peer cannot flood the log or fake a log line."""
    op = message.get("op") if isinstance(message, dict) else None
    return repr(op[:30]) if isinstance(op, str) else type(op).__name__


def parse_hex(value, max_digits: int):
    """A lowercase hex string from the wire as an int, or None if it is not one."""
    if not isinstance(value, str) or not 0 < len(value) <= max_digits:
        return None
    if not LOWER_HEX.fullmatch(value):
        return None
    return int(value, 16)


def wire_short(value) -> str:
    """First 8 hex digits of a value from the wire for the log; anything that is
    not hex is shown with repr, so a peer cannot break or fake a log line."""
    if not isinstance(value, str):
        return type(value).__name__
    return value[:8] if LOWER_HEX.fullmatch(value[:8]) else repr(value[:8])


def is_upload(message) -> bool:
    """True for a message whose op is one of the founder's upload ops."""
    return (isinstance(message, dict) and isinstance(message.get("op"), str)
            and message["op"] in UPLOAD_OPS)


def signature_ok(public_key, transcript: list, signature_hex) -> bool:
    if not isinstance(signature_hex, str):
        return False
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(transcript),
                          ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


MAX_OUTSTANDING_NONCES = 10_000


class NonceBook:
    """The nonces N handed out for non-interactive login.

    N is random, and consume(N) works once per issued N, so a replayed N is refused.
    """

    def __init__(self):
        self.outstanding = {}   # issued, unused N; a dict keeps insertion order
        self.lock = threading.Lock()

    def issue(self) -> int:
        with self.lock:
            while True:
                N = secrets.randbits(128)
                if N not in self.outstanding:
                    self.outstanding[N] = True
                    if len(self.outstanding) > MAX_OUTSTANDING_NONCES:
                        # Nonces that were asked for but never used: drop the oldest.
                        del self.outstanding[next(iter(self.outstanding))]
                    return N

    def consume(self, N: int) -> bool:
        """True if N was issued and not used yet; it is then used up."""
        with self.lock:
            if N in self.outstanding:
                del self.outstanding[N]
                return True
            return False


@dataclass(frozen=True)
class DecryptionShare:
    """One member's answer in an opening. Its proof was checked before it was stored
    (under --weak no-proof there is no proof and nothing is checked)."""
    i: int      # the member index, from the logged-in session name
    d: int      # d_i = c_1^(s_i) mod p
    T1: int | None   # None under --weak no-proof: no proof was sent
    T2: int | None
    z: int | None


@dataclass
class Opening:
    """A request to open the vault and the shares collected for it. c_1 is the stored
    vault's "c1"; h_i comes from the stored commitments."""
    requester: str
    request: dict                                 # the accepted "open" request
    shares: dict = field(default_factory=dict)    # i -> DecryptionShare


@dataclass
class Vote:
    """An open vote on a spending request and the ballots accepted for it."""
    number: int
    requester: str
    request: dict                                 # the accepted "spend" request
    ballots: dict = field(default_factory=dict)   # name -> (c_1, c_2)
    tally: tuple | None = None   # (C_1, C_2), once all n members have voted
    shares: dict = field(default_factory=dict)    # i -> DecryptionShare of C_1


def load_registrations(path: Path) -> dict:
    """name -> X_M from the file register() writes; {} if there is none yet.
    A file that cannot be read raises ValueError: starting without it would let
    anyone register a new X_M for a name that already has one."""
    if not path.exists():
        return {}
    stored = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(stored, dict):
        raise ValueError(f"{path} does not hold the registered login keys")
    registered = {}
    for name, value in stored.items():
        X_M = parse_hex(value, ELEMENT_HEX_DIGITS)
        if X_M is None or not is_valid_element(X_M):
            raise ValueError(f"{path}: the X_M stored for {name!r:.30} is not a group element")
        registered[name] = X_M
    return registered


class ServerState:
    """What the server remembers between connections. It is in memory only, except
    the registered login keys, which are also kept in registrations if given."""

    def __init__(self, registrations: Path | None = None):
        self.registrations = registrations
        # name -> X_M, the first one received
        self.registered = {} if registrations is None else load_registrations(registrations)
        self.last_seq = {}        # name -> last accepted request number
        self.ledger = []          # accepted requests, in order
        self.commitments = None   # {"t", "n", "C", "sig"} as the founder uploaded them
        self.vault = None         # {"c1", "c2", "file", "sig"} as the founder uploaded them
        self.opening = None       # the current Opening; read it with current_opening()
        self.votes = {}           # number -> Vote, one per spending request, oldest first
        self.nonces = NonceBook()
        self.lock = threading.Lock()

    @property
    def vote(self) -> Vote | None:
        """The most recently opened vote."""
        return next(reversed(self.votes.values()), None)

    def register(self, name: str, X_M: int) -> bool:
        with self.lock:
            if name in self.registered:
                return False
            registered = {**self.registered, name: X_M}
            if self.registrations is not None:
                # Written before it is accepted, and replaced in one step.
                temporary = self.registrations.with_name(self.registrations.name + ".tmp")
                temporary.write_text(json.dumps({member: format(value, "x")
                                                 for member, value in registered.items()}),
                                     encoding="utf-8")
                os.replace(temporary, self.registrations)
            self.registered = registered
            return True

    def store_commitments(self, upload: dict) -> str:
        """Keep the first upload: "stored", "same" (identical values, nothing
        changes) or "different" (refused)."""
        with self.lock:
            if self.commitments is None:
                self.commitments = upload
                return "stored"
            same = all(self.commitments[key] == upload[key] for key in ("t", "n", "C"))
            return "same" if same else "different"

    def store_vault(self, upload: dict) -> str:
        """Keep the first upload: "stored", "same" (identical values, nothing
        changes) or "different" (refused)."""
        with self.lock:
            if self.vault is None:
                self.vault = upload
                return "stored"
            same = all(self.vault[key] == upload[key] for key in ("c1", "c2", "file"))
            return "same" if same else "different"

    def start_opening(self, requester: str, request: dict) -> Opening | None:
        """Start a new opening with no shares. Returns the one it replaces, if any."""
        with self.lock:
            earlier, self.opening = self.opening, Opening(requester, request)
            return earlier

    def add_share(self, share: DecryptionShare) -> int | None:
        """Add a share to the current opening, which must exist. Returns how many it
        has now, or None if this member already has one (the first one is kept)."""
        with self.lock:
            if share.i in self.opening.shares:
                return None
            self.opening.shares[share.i] = share
            return len(self.opening.shares)

    def current_opening(self) -> Opening | None:
        """A copy of the current opening, safe to read while other threads add shares."""
        with self.lock:
            if self.opening is None:
                return None
            return Opening(self.opening.requester, self.opening.request,
                           dict(self.opening.shares))

    def start_vote(self, requester: str, request: dict) -> Vote:
        """Open a vote with a fresh number."""
        with self.lock:
            number = secrets.randbits(32)
            while number in self.votes:
                number = secrets.randbits(32)
            self.votes[number] = Vote(number, requester, request)
            return self.votes[number]

    def add_ballot(self, number: int, name: str, c1: int, c2: int) -> str:
        """Store one ballot: "stored", "closed" (no vote has this number) or "second"
        (this member already has one, which is kept)."""
        with self.lock:
            vote = self.votes.get(number)
            if vote is None:
                return "closed"
            if name in vote.ballots:
                return "second"
            vote.ballots[name] = (c1, c2)
            return "stored"

    def start_tally(self, number: int, n: int) -> Vote | None:
        """If this vote has all n ballots and no tally yet, multiply them:
        C_1 = product of c_1, C_2 = product of c_2 mod p. Returns the vote then."""
        with self.lock:
            vote = self.votes.get(number)
            if vote is None or vote.tally is not None or len(vote.ballots) != n:
                return None
            C1 = C2 = 1
            for c1, c2 in vote.ballots.values():
                C1, C2 = C1 * c1 % P, C2 * c2 % P
            vote.tally = (C1, C2)
            return vote

    def vote_to_tally(self, t: int) -> Vote | None:
        """The oldest vote that has a tally and still needs shares; if none does,
        the latest vote."""
        with self.lock:
            for vote in self.votes.values():
                if vote.tally is not None and len(vote.shares) < t:
                    return vote
            return self.vote

    def add_tally_share(self, number: int, share: DecryptionShare):
        """Add a share of C_1 to a vote: the count of shares, "closed" (no such
        vote, or no tally yet) or None (this member already sent one)."""
        with self.lock:
            vote = self.votes.get(number)
            if vote is None or vote.tally is None:
                return "closed"
            if share.i in vote.shares:
                return None
            vote.shares[share.i] = share
            return len(vote.shares)

    def check_request(self, name: str, public_key, request: dict) -> str | None:
        """Verify one request and use up its seq; check and update of seq are one
        step. Returns None if it is good, else which check failed."""
        with self.lock:
            problem = request_problem(public_key, name, request, self.last_seq.get(name, 0))
            if problem is None:
                self.last_seq[name] = request["seq"]
            return problem

    def add_to_ledger(self, name: str, request: dict) -> None:
        with self.lock:
            self.ledger.append({"group": GROUP, "name": name, **request})


@dataclass
class Session:
    """Everything one member connection knows about its peer."""
    name: str
    public_key: ec.EllipticCurvePublicKey
    channel: SecureChannel
    logged_in: bool = False
    R: int | None = None    # the R the member sent, stored before e was minted
    e: int | None = None    # the challenge minted for that R
    N: int | None = None    # the nonce issued for non-interactive login


@dataclass
class ServerIdentity:
    private_key: ec.EllipticCurvePrivateKey
    certificate: dict
    founder_public_key: ec.EllipticCurvePublicKey


def load_identity(directory: Path, founder_pub: Path) -> ServerIdentity:
    return ServerIdentity(
        private_key=serialization.load_pem_private_key(
            (directory / "private_key.pem").read_bytes(), password=None),
        certificate=json.loads((directory / "cert.json").read_text(encoding="utf-8")),
        founder_public_key=serialization.load_pem_public_key(founder_pub.read_bytes()),
    )


class Server:
    def __init__(self, identity: ServerIdentity, log, host: str = HOST, port: int = SERVER_PORT,
                 weak: str | None = None, registrations: Path | None = None):
        self.identity = identity
        self.log = log
        self.weak = weak
        self.state = ServerState(registrations)
        for name, X_M in self.state.registered.items():
            log.info("%s: loaded registered X_M=%s from %s", name, short(X_M), registrations)
        self.listener = socket.create_server((host, port))
        # On Windows Ctrl+C is only seen between calls, so accept() must return regularly.
        self.listener.settimeout(1.0)
        self.port = self.listener.getsockname()[1]
        self.closed = False

    # --- accepting connections -------------------------------------------------

    def serve_forever(self) -> None:
        self.log.info("listening on port %d", self.port)
        while True:
            try:
                conn, address = self.listener.accept()
            except TimeoutError:
                continue
            except OSError as exc:
                if self.closed:
                    return
                # A failed accept (for example too many open files) must not stop the server.
                self.log.warning("accept failed: %s", exc)
                continue
            threading.Thread(target=self.serve_connection, args=(conn, address),
                             daemon=True).start()

    def close(self) -> None:
        self.closed = True
        try:
            # On Linux, close() alone leaves a thread blocked in accept(); shutdown wakes it.
            self.listener.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass  # Windows: closing the socket is what wakes accept()
        self.listener.close()

    def serve_connection(self, conn: socket.socket, address) -> None:
        conn.settimeout(SOCKET_TIMEOUT_SECONDS)
        with conn:
            try:
                first = recv_json(conn)
                if is_upload(first):
                    self.upload_loop(conn, first)
                else:
                    session = self.handshake(conn, first)
                    self.log.info("%s: connected%s", session.name,
                                  "" if self.weak == NO_ENCRYPTION else ", secure channel up")
                    self.message_loop(conn, session)
            except HandshakeError as exc:
                self.log.warning("handshake REFUSED from %s: %s", address[1], exc)
            except (ChannelError, ProtocolError, RecursionError, ValueError, OSError) as exc:
                # Anything the peer sends that cannot be read ends its connection.
                self.log.warning("connection %s closed: %s", address[1], exc)
        self.log.info("connection %s ended", address[1])

    # --- founder uploads -------------------------------------------------------

    def upload_loop(self, conn: socket.socket, message: dict) -> None:
        """A founder upload connection: plain JSON frames, uploads only. No --weak
        option changes it. Any other frame ends the connection without a reply."""
        self.log.info("founder upload: connected, plain frames, no handshake")
        while message is not None:
            if not is_upload(message):
                self.log.warning("founder upload: received op=%s -> connection closed: "
                                 "not an upload", op_of(message))
                return
            send_json(conn, self.answer_upload(message))
            message = recv_json(conn)

    def answer_upload(self, message: dict) -> dict:
        handlers = {"upload-commitments": self.on_upload_commitments,
                    "upload-vault": self.on_upload_vault}
        return handlers[message["op"]](message)

    # --- handshake -------------------------------------------------------------

    def handshake(self, conn: socket.socket, hello) -> Session:
        """hello is the connection's first frame, already read."""
        if not isinstance(hello, dict) or set(hello) != {"cert", "X"}:
            raise HandshakeError("first message is not {cert, X}: fields %.60r"
                                 % (sorted(map(str, hello)) if isinstance(hello, dict) else hello,))

        certificate = hello["cert"]
        name = certificate.get("name") if isinstance(certificate, dict) else None
        if not isinstance(name, str) or not MEMBER_NAME.fullmatch(name):
            raise HandshakeError(f"certificate does not name a member: name {name!r:.30}")
        cert_sig = certificate.get("sig")
        accepted, reason = check_certificate(certificate, self.identity.founder_public_key, name)
        if not accepted:
            raise HandshakeError(f"{name}: {reason[:200]!r} sig={short_sig(cert_sig)}")
        self.log.info("%s: certificate OK (group %s) founder sig=%s", name, GROUP, short_sig(cert_sig))

        X_hex = hello["X"]
        try:
            public_key_from_hex(X_hex)
        except (TypeError, ValueError) as exc:
            raise HandshakeError(f"{name}: X={wire_short(X_hex)} is not a point on P-256") from exc

        y = generate_p256_keypair()  # fresh for this connection only
        try:
            Y_hex = public_key_to_hex(y.public_key())
            if self.weak == "unsigned-handshake":
                server_sig = ""  # weak mode: nobody signs the handshake
            else:
                server_sig = self.identity.private_key.sign(
                    canonical_json(["hs-server", GROUP, name, X_hex, Y_hex]),
                    ec.ECDSA(hashes.SHA256())).hex()
            send_json(conn, {"cert": self.identity.certificate, "Y": Y_hex, "sig": server_sig})
            self.log.info("%s: sent server certificate, Y=%s sig=%s",
                          name, short(Y_hex), short_sig(server_sig) or "(none)")

            reply = recv_json(conn)
            if reply is None:
                raise HandshakeError(f"{name}: the member closed the connection before "
                                     "sending its signature")
            if not isinstance(reply, dict):
                raise HandshakeError(f"{name}: the member's reply is not an object")
            member_key = serialization.load_pem_public_key(certificate["public_key"].encode())
            if self.weak == "unsigned-handshake":
                self.log.warning("%s: member signature NOT checked (weak): X=%s Y=%s",
                                 name, short(X_hex), short(Y_hex))
            elif not signature_ok(member_key, ["hs-member", GROUP, name, X_hex, Y_hex], reply.get("sig")):
                raise HandshakeError(f"{name}: member signature INVALID: X={short(X_hex)} "
                                     f"Y={short(Y_hex)} sig={short_sig(reply.get('sig'))}")
            else:
                self.log.info("%s: member signature OK: X=%s Y=%s sig=%s", name,
                              short(X_hex), short(Y_hex), short_sig(reply["sig"]))

            shared = y.exchange(ec.ECDH(), public_key_from_hex(X_hex))
            member_to_server, server_to_member = derive_directional_keys(shared, name, X_hex, Y_hex)
        finally:
            del y  # no later step needs it
        channel = SecureChannel(send_key=server_to_member, receive_key=member_to_server)
        return Session(name=name, public_key=member_key, channel=channel)

    # --- encrypted messages ----------------------------------------------------

    def message_loop(self, conn: socket.socket, session: Session) -> None:
        while (message := self.receive(conn, session)) is not None:
            if not isinstance(message, dict) or not isinstance(message.get("op"), str):
                raise ProtocolError("message is not an object with an op")
            self.send(conn, session, self.answer(session, message))

    def receive(self, conn: socket.socket, session: Session):
        """The next message, or None when the member hung up."""
        if self.weak == NO_ENCRYPTION:
            message = recv_json(conn)
            if message is not None:
                self.log.warning("%s: PLAIN frame received, op=%s", session.name, op_of(message))
            return message
        frame = recv_bytes(conn)
        return None if frame is None else json.loads(session.channel.decrypt(frame))

    def send(self, conn: socket.socket, session: Session, reply: dict) -> None:
        if self.weak == NO_ENCRYPTION:
            self.log.warning("%s: PLAIN frame sent, op=%s", session.name, reply["op"])
            send_json(conn, reply)
        else:
            payload = json.dumps(reply, separators=(",", ":")).encode()
            send_bytes(conn, session.channel.encrypt(payload))

    def answer(self, session: Session, message: dict) -> dict:
        handlers = {
            "register": self.on_register,
            "login-interactive": self.on_login_interactive,
            "login-proof": self.on_login_proof,
            "login-noninteractive-start": self.on_nonce_start,
            "login-noninteractive-proof": self.on_nonce_proof,
            "upload-commitments": self.on_not_allowed,
            "upload-vault": self.on_not_allowed,
        }
        # Any op that is not a control op is a signed request: the message itself
        # is {"op", "seq", "body", "sig"} (handout, "Signed requests"). A request
        # cannot use a control op name; that name is handled as the control message.
        handler = handlers.get(message["op"], self.on_request)
        return handler(session, message)

    def on_register(self, session: Session, message: dict) -> dict:
        X_M = parse_hex(message.get("X_M"), 512)  # lowercase hex, at most 2048 bits
        if X_M is None or not is_valid_element(X_M):
            self.log.warning("%s: register REFUSED: X_M=%s is not a group element", session.name,
                             wire_short(message.get("X_M")))
            return {"op": "register-result", "ok": False}
        ok = self.state.register(session.name, X_M)
        self.log.info("%s: register X_M=%s %s", session.name, short(X_M),
                      "accepted" if ok else "REFUSED (a login key is already stored): kept X_M="
                      + short(self.state.registered[session.name]))
        return {"op": "register-result", "ok": ok}

    def login_failed(self, session: Session, why: str) -> dict:
        self.log.warning("%s: login FAILED: %s", session.name, why)
        return {"op": "login-result", "ok": False}

    def on_login_interactive(self, session: Session, message: dict) -> dict:
        """Move 1: keep the member's R first, only then mint the challenge e."""
        session.R = session.e = None
        R = parse_hex(message.get("R"), ELEMENT_HEX_DIGITS)
        if R is None or not is_valid_element(R):
            return self.login_failed(session, f"R={wire_short(message.get('R'))} "
                                              "is missing or not a group element")
        if session.name not in self.state.registered:
            return self.login_failed(session, "no login key registered")
        session.R = R
        session.e = secrets.randbits(128)
        self.log.info("%s: login (interactive): R=%s stored, challenge e=%s", session.name,
                      short(R), short(session.e))
        return {"op": "login-challenge", "e": format(session.e, "x")}

    def on_login_proof(self, session: Session, message: dict) -> dict:
        """Move 3: check z against the STORED R and e; both are used up."""
        R, e = session.R, session.e
        session.R = session.e = None
        if R is None or e is None:
            return self.login_failed(session, "login-proof without a stored R and challenge")
        z = parse_hex(message.get("z"), ELEMENT_HEX_DIGITS)
        if z is None:
            return self.login_failed(session, f"z={wire_short(message.get('z'))} is not valid hex")
        X_M = self.state.registered[session.name]
        ok = verify_interactive_login(R, z, e, X_M, P, Q, G)
        session.logged_in = session.logged_in or ok
        self.log.info("%s: login (interactive): R=%s e=%s z=%s g^z = R*X^e: %s", session.name,
                      short(R), short(e), short(z), "OK" if ok else "FAILED")
        return {"op": "login-result", "ok": ok}

    def on_nonce_start(self, session: Session, message: dict) -> dict:
        session.N = self.state.nonces.issue()
        self.log.info("%s: login (non-interactive): issued N=%s", session.name, short(session.N))
        return {"op": "login-nonce", "N": format(session.N, "x")}

    def on_nonce_proof(self, session: Session, message: dict) -> dict:
        N, session.N = session.N, None
        if N is None:
            return self.login_failed(session, "proof without an issued nonce")
        if not self.state.nonces.consume(N):
            return self.login_failed(session, f"nonce N={short(N)} already used or never issued")
        R = parse_hex(message.get("R"), ELEMENT_HEX_DIGITS)
        z = parse_hex(message.get("z"), ELEMENT_HEX_DIGITS)
        if R is None or z is None:
            return self.login_failed(session, f"R={wire_short(message.get('R'))} or "
                                              f"z={wire_short(message.get('z'))} is not valid hex")
        if session.name not in self.state.registered:
            return self.login_failed(session, "no login key registered")
        X_M = self.state.registered[session.name]
        ok = verify_noninteractive_login(session.name, R, z, N, X_M, P, Q, G)
        session.logged_in = session.logged_in or ok
        e = H("login", session.name, X_M, R, N, q=Q)
        self.log.info("%s: login (non-interactive): N=%s R=%s e=%s z=%s g^z = R*X^e: %s", session.name,
                      short(N), short(R), short(e), short(z), "OK" if ok else "FAILED")
        return {"op": "login-result", "ok": ok}

    def on_not_allowed(self, session: Session, message: dict) -> dict:
        """An upload op sent on a member session, which may not upload."""
        self.log.warning("%s: received op=%s -> REFUSED: not allowed for this session",
                         session.name, op_of(message))
        return {"op": "upload-result", "ok": False}

    def upload_refused(self, why: str, op: str = "upload-commitments") -> dict:
        self.log.warning("founder upload: %s received -> REJECTED: %s", op, why)
        return {"op": "upload-result", "ok": False}

    def on_upload_commitments(self, message: dict) -> dict:
        """Store the founder's C_0..C_(t-1) after checking shape, signature and elements."""
        t, n, C_hex, sig = (message.get(key) for key in ("t", "n", "C", "sig"))
        # type() and not isinstance(): true and false are not numbers here.
        if type(t) is not int or type(n) is not int or not 1 <= t <= n:
            return self.upload_refused("need integers 1 <= t <= n, "
                                       f"got t={t!r:.20} n={n!r:.20}")
        if not isinstance(C_hex, list) or len(C_hex) != t:
            count = len(C_hex) if isinstance(C_hex, list) else type(C_hex).__name__
            return self.upload_refused(f"t={t} n={n}: C must be a list of t values, "
                                       f"got {count}")
        C = [parse_hex(value, ELEMENT_HEX_DIGITS) for value in C_hex]
        for k, value in enumerate(C):
            # One spelling per number, so equal values are equal strings.
            if value is None or format(value, "x") != C_hex[k]:
                return self.upload_refused(f"t={t} n={n}: C_{k}={wire_short(C_hex[k])} "
                                           "is not lowercase hex without leading zeros")
        shown = f"t={t} n={n} C=[{', '.join(short(value) for value in C)}] sig={short_sig(sig)}"
        transcript = ["commitments", GROUP, t, n, C_hex]
        if not (isinstance(sig, str) and LOWER_HEX.fullmatch(sig)
                and signature_ok(self.identity.founder_public_key, transcript, sig)):
            return self.upload_refused(f"{shown}: founder signature INVALID")
        for k, value in enumerate(C):
            if not is_valid_element(value):
                return self.upload_refused(f"{shown}: C_{k}={short(value)} "
                                           "is not a group element")
        result = self.state.store_commitments({"t": t, "n": n, "C": C_hex, "sig": sig})
        if result == "different":
            return self.upload_refused(f"{shown}: signature OK, but different "
                                       "commitments are already stored")
        self.log.info("founder upload: upload-commitments received: %s: "
                      "signature OK, elements OK -> %s", shown,
                      "ACCEPTED, stored" if result == "stored"
                      else "ACCEPTED, same values already stored, nothing changed")
        return {"op": "upload-result", "ok": True}

    def on_upload_vault(self, message: dict) -> dict:
        """Store the founder's c_1, c_2 and encrypted file after checking shape,
        signature and elements."""
        c1_hex, c2_hex, file_hex, sig = (message.get(key) for key in ("c1", "c2", "file", "sig"))

        def refused(why: str) -> dict:
            return self.upload_refused(why, "upload-vault")

        values = []
        for label, text in (("c1", c1_hex), ("c2", c2_hex)):
            value = parse_hex(text, ELEMENT_HEX_DIGITS)
            # One spelling per number, so equal values are equal strings.
            if value is None or format(value, "x") != text:
                return refused(f"{label}={wire_short(text)} "
                               "is not lowercase hex without leading zeros")
            values.append(value)
        c1, c2 = values
        shown = f"c1={short(c1)} c2={short(c2)}"
        if not (isinstance(file_hex, str) and len(file_hex) % 2 == 0
                and LOWER_HEX.fullmatch(file_hex)):
            size = (f"{len(file_hex)} characters" if isinstance(file_hex, str)
                    else type(file_hex).__name__)
            return refused(f"{shown}: file={wire_short(file_hex)} ({size}) is not lowercase hex "
                           "of at least one whole byte")
        file_hash = sha256(bytes.fromhex(file_hex)).hex()
        shown += (f" file={file_hex[:8]} ({len(file_hex) // 2} bytes) "
                  f"SHA-256={file_hash[:8]} sig={short_sig(sig)}")
        transcript = ["vault", GROUP, c1_hex, c2_hex, file_hash]
        if not (isinstance(sig, str) and LOWER_HEX.fullmatch(sig)
                and signature_ok(self.identity.founder_public_key, transcript, sig)):
            return refused(f"{shown}: founder signature INVALID")
        for label, value in (("c1", c1), ("c2", c2)):
            if not is_valid_element(value):
                return refused(f"{shown}: {label}={short(value)} is not a group element")
        result = self.state.store_vault({"c1": c1_hex, "c2": c2_hex, "file": file_hex,
                                         "sig": sig})
        if result == "different":
            return refused(f"{shown}: signature OK, but a different vault is already stored")
        self.log.info("founder upload: upload-vault received: %s: signature OK, elements OK -> %s",
                      shown,
                      "ACCEPTED, stored" if result == "stored"
                      else "ACCEPTED, same values already stored, nothing changed")
        return {"op": "upload-result", "ok": True}

    def on_request(self, session: Session, message: dict) -> dict:
        """The message is the request itself: {"op", "seq", "body", "sig"}.
        get-commitments and get-vault are such requests; their replies carry the
        stored commitments or vault. For open, ok is also false when the accepted
        request's operation is refused. A decryption-share, tally-share or ballot is
        added to the ledger only after it has been checked."""
        request = message
        sig = short_sig(request.get("sig"))
        refused = {"op": FETCH_REPLIES.get(request.get("op"), "request-result"), "ok": False}
        if not session.logged_in:
            self.log.warning("%s: request op=%s REJECTED: not logged in, sig=%s",
                             session.name, op_of(message), sig)
            return refused
        problem = self.state.check_request(session.name, session.public_key, request)
        if problem is not None:
            self.log_request(session, request, f"REJECTED ({problem})")
            return refused
        if request["op"] == "decryption-share":
            return self.share_reply(self.collect_share(session, request))
        if request["op"] == "tally-share":
            return self.share_reply(self.collect_tally_share(session, request))
        if request["op"] == "ballot":
            return self.share_reply(self.collect_ballot(session, request))
        self.accept_into_ledger(session, request)
        if request["op"] == "get-commitments":
            return self.send_commitments(session)
        if request["op"] == "get-vault":
            return self.send_vault(session)
        if request["op"] == "get-tally":
            return self.send_tally(session)
        if request["op"] == "complaint":
            self.log_complaint(session, sig)
        if request["op"] == "spend":
            self.open_vote(session, request)
        if request["op"] == "open":
            return {"op": "request-result", "ok": self.open_vault(session, request)}
        return {"op": "request-result", "ok": True}

    def log_request(self, session: Session, request: dict, decision: str) -> None:
        self.log.info("%s: request seq=%.30s op=%s body=%.80r sig=%s -> %s", session.name,
                      repr(request.get("seq")), op_of(request), request.get("body"),
                      short_sig(request.get("sig")), decision)

    def accept_into_ledger(self, session: Session, request: dict) -> None:
        self.state.add_to_ledger(session.name, request)
        self.log_request(session, request, "signature OK, ACCEPTED, added to ledger")

    def share_reply(self, problem: str | None) -> dict:
        """The reply to a share or ballot: a refusal says why (not under --weak
        no-proof, whose messages stay as they were)."""
        if problem is None:
            return {"op": "request-result", "ok": True}
        reply = {"op": "request-result", "ok": False}
        if self.weak != NO_PROOF:
            reply["reason"] = problem
        return reply

    def open_vote(self, session: Session, request: dict) -> None:
        """An accepted spending request: open a new vote on it."""
        vote = self.state.start_vote(session.name, request)
        self.log.info("%s: spending request from %s -> opened vote number %d",
                      session.name, session.name, vote.number)

    def collect_ballot(self, session: Session, request: dict) -> str | None:
        """A correctly signed "ballot" request: check the ballot's form, signature and
        group elements, and store it (and add the request to the ledger) as this
        member's one ballot for that vote. Returns None if accepted, else why not."""
        body = request["body"]
        name = session.name
        number = body.get("vote")
        shown = (f"vote={number!r:.20} c1={wire_short(body.get('c1'))} "
                 f"c2={wire_short(body.get('c2'))} sig={short_sig(body.get('ballot_sig'))}")

        def refused(why: str) -> str:
            self.log.warning("ballot from %s: %s -> %s, rejected", name, shown, why)
            return why

        if set(body) != BALLOT_KEYS or type(number) is not int:
            return refused("wrong fields")
        c1_hex, c2_hex = body["c1"], body["c2"]
        c1 = parse_hex(c1_hex, ELEMENT_HEX_DIGITS)
        c2 = parse_hex(c2_hex, ELEMENT_HEX_DIGITS)
        if c1 is None or c2 is None or c1_hex.startswith("0") or c2_hex.startswith("0"):
            return refused("c1 or c2 is not lowercase hex")
        commitments = self.state.commitments
        if commitments is None:
            return refused("no commitments are stored")
        if int(name[1:]) > commitments["n"]:
            return refused(f"not one of the {commitments['n']} members")
        if not verify_ballot(session.public_key, GROUP, name, number, c1_hex, c2_hex,
                             body["ballot_sig"]):
            return refused("signature FAILED")
        if not (is_valid_element(c1) and is_valid_element(c2)):
            return refused("c1 or c2 is not a group element")
        result = self.state.add_ballot(number, name, c1, c2)
        if result == "closed":
            return refused("this vote is not open")
        if result == "second":
            return refused("a ballot from this member is already stored")
        self.accept_into_ledger(session, request)
        self.log.info("ballot from %s: %s -> signature OK, elements OK, ACCEPTED", name, shown)
        vote = self.state.start_tally(number, commitments["n"])
        if vote is not None:
            C1, C2 = vote.tally
            self.log.info("vote %d: all n=%d ballots are in -> tally C1=%s C2=%s (products of "
                          "the c1 and c2 of every ballot; no single ballot is decrypted)",
                          vote.number, commitments["n"], short(C1), short(C2))
        return None

    def send_tally(self, session: Session) -> dict:
        """The reply to an accepted get-tally request: C_1 and C_2 of the oldest vote
        that is waiting for tally shares."""
        stored = self.state.commitments
        vote = self.state.vote_to_tally(stored["t"] if stored else 0)
        if vote is None or vote.tally is None:
            self.log.warning("%s: get-tally -> nothing sent: %s", session.name,
                             "no vote is open" if vote is None else
                             f"vote {vote.number} has {len(vote.ballots)} ballots, not all n yet")
            return {"op": "tally", "ok": False}
        C1, C2 = vote.tally
        self.log.info("%s: get-tally received -> sent vote=%d C1=%s C2=%s", session.name,
                      vote.number, short(C1), short(C2))
        return {"op": "tally", "vote": vote.number, "C1": format(C1, "x"),
                "C2": format(C2, "x")}

    def collect_tally_share(self, session: Session, request: dict) -> str | None:
        """A correctly signed "tally-share" request: the same checks as a decryption
        share (M2), with C_1 of the named vote in place of the vault's c_1. Store it
        only if its proof is good; with t shares, combine them and find T. Returns
        None if the share was accepted, else why not."""
        body = request["body"]
        number = body.get("vote")
        shown = f"vote={number!r:.20} " + " ".join(
            f"{key}={wire_short(body[key]) if key in body else '(missing)'}"
            for key in SHARE_KEYS)

        def refused(why: str) -> str:
            self.log.warning("%s: tally share from %s: %s -> REFUSED: %s",
                             session.name, session.name, shown, why)
            return why

        if set(body) != TALLY_SHARE_KEYS or type(number) is not int:
            return refused("the body must have exactly the keys vote, d, T1, T2, z")
        values = {}
        for key in SHARE_KEYS:
            value = parse_hex(body[key], ELEMENT_HEX_DIGITS)
            if value is None or format(value, "x") != body[key]:
                return refused(f"{key} is not lowercase hex without leading zeros "
                               f"(at most {ELEMENT_HEX_DIGITS} digits)")
            values[key] = value
        for key in ("d", "T1", "T2"):
            if not is_valid_element(values[key]):
                return refused(f"{key} is not a group element")
        if values["z"] >= Q:
            return refused("z is not below q")
        stored, vote = self.state.commitments, self.state.votes.get(number)
        if stored is None:
            return refused("no commitments are stored")
        if vote is None or vote.tally is None:
            return refused("this vote is not open, or not all n ballots are in")
        i = int(session.name[1:])  # the name is M<number>, checked in the handshake
        if not 1 <= i <= stored["n"]:
            return refused(f"member {i} is not one of the n={stored['n']} members")
        C1, C2 = vote.tally
        h_i = verification_key(i, [int(value, 16) for value in stored["C"]], P, Q)
        proof = {key: body[key] for key in SHARE_KEYS}
        proof_ok, _ = verify_dec_share(i, C1, h_i, proof)
        if not proof_ok:
            self.log.warning("tally share from %s: vote=%d C1=%s d=%s proof FAILED, rejected; "
                             "g^z = T1*h_i^e and C1^z = T2*d^e: FAILED",
                             session.name, number, short(C1), wire_short(body["d"]))
            return "proof failed"
        count = self.state.add_tally_share(number, DecryptionShare(i, **values))
        if count == "closed":
            return refused("this vote is not open, or not all n ballots are in")
        if count is None:
            return refused("this member already sent a share for this vote, the first is kept")
        self.accept_into_ledger(session, request)
        t = stored["t"]
        self.log.info("%s: tally share from %s: %s -> proof OK, stored, shares collected: %d, "
                      "t=%d; g^z = T1*h_i^e and C1^z = T2*d^e: OK",
                      session.name, session.name, shown, count, t)
        if count < t:
            self.log.info("vote %d: %d of t=%d tally shares, fewer than t: no result yet",
                          number, count, t)
        elif count == t:
            self.decide_vote(number, stored["n"])
        return None

    def decide_vote(self, number: int, n: int) -> None:
        """The vote has just reached t accepted shares of C_1: combine them into
        g^T = C_2 / C_1^s, find T by trying 0, 1, ..., n, and log the result."""
        vote = self.state.votes.get(number)
        if vote is None:
            return
        shares = dict(vote.shares)
        S = sorted(shares)
        g_T = combine(vote.tally[1], {i: share.d for i, share in shares.items()}, S)
        T = next((k for k in range(n + 1) if pow(G, k, P) == g_T), None)
        if T is None:
            self.log.warning("vote %d: tally with S=%s: g^T=%s is not g^0 .. g^%d: no result",
                             number, S, short(g_T), n)
            return
        self.log.info("vote %d: tally with S=%s: g^T=%s, T=%d yes votes of n=%d -> %s "
                      "(passes if T >= %d)", number, S, short(g_T), T, n,
                      "PASSED" if T >= PASS_THRESHOLD else "REJECTED", PASS_THRESHOLD)

    def open_vault(self, session: Session, request: dict) -> bool:
        """An accepted "open" request: start a new opening. The body is not looked at."""
        vault = self.state.vault
        c1 = "(none)" if vault is None else vault["c1"][:8]
        if vault is None or self.state.commitments is None:
            self.log.warning("%s: open received from %s: c1=%s -> REFUSED: %s", session.name,
                             session.name, c1, "no vault is stored" if vault is None
                             else "no commitments are stored")
            return False
        earlier = self.state.start_opening(session.name, request)
        discarded = "" if earlier is None else (
            f"; earlier opening asked by {earlier.requester} discarded "
            f"with {len(earlier.shares)} shares")
        self.log.info("%s: open received from %s: c1=%s -> ACCEPTED, new opening with no "
                      "shares%s", session.name, session.name, c1, discarded)
        return True

    def collect_share(self, session: Session, request: dict) -> str | None:
        """A correctly signed "decryption-share" request: check its form and its proof,
        and store it in the current opening (and the ledger) only if both are good.
        Returns None if the share was accepted, else why not."""
        body = request["body"]
        shown = " ".join(f"{key}={wire_short(body[key]) if key in body else '(missing)'}"
                         for key in SHARE_KEYS)

        def refused(why: str) -> str:
            self.log.warning("%s: decryption share from %s: %s -> REFUSED: %s",
                             session.name, session.name, shown, why)
            return why

        if self.state.current_opening() is None:
            return refused("no opening is active")
        keys = ("d",) if self.weak == NO_PROOF else SHARE_KEYS
        if set(body) != set(keys):
            return refused("the body must have exactly the keys " + ", ".join(keys))
        values = dict.fromkeys(SHARE_KEYS)
        for key in keys:
            value = parse_hex(body[key], ELEMENT_HEX_DIGITS)
            if value is None or format(value, "x") != body[key]:
                return refused(f"{key} is not lowercase hex without leading zeros "
                               f"(at most {ELEMENT_HEX_DIGITS} digits)")
            values[key] = value
        for key in ("d", "T1", "T2"):
            if key in keys and not is_valid_element(values[key]):
                return refused(f"{key} is not a group element")
        if "z" in keys and values["z"] >= Q:
            return refused("z is not below q")
        i = int(session.name[1:])  # the name is M<number>, checked in the handshake
        vault, stored = self.state.vault, self.state.commitments
        if vault is None or stored is None:
            return refused("no vault or commitments are stored")
        if not 1 <= i <= stored["n"]:
            return refused(f"member {i} is not one of the n={stored['n']} members")
        h_i = verification_key(i, [int(value, 16) for value in stored["C"]], P, Q)
        if self.weak == NO_PROOF:
            proof_ok = True
            self.log.warning("decryption share from %s: d=%s NO proof checked (weak no-proof)",
                             session.name, wire_short(body["d"]))
        else:
            proof_ok, _ = verify_dec_share(i, int(vault["c1"], 16), h_i, body)
        if not proof_ok:
            self.log.warning("decryption share from %s: d=%s proof FAILED, rejected; "
                             "g^z = T1*h_i^e and c1^z = T2*d^e: FAILED",
                             session.name, wire_short(body["d"]))
            return "proof failed"
        count = self.state.add_share(DecryptionShare(i, **values))
        if count is None:
            return refused("this member already has a share in this opening, the first is kept")
        self.accept_into_ledger(session, request)
        self.log.info("%s: decryption share from %s: %s -> %s, stored, "
                      "shares collected: %d, t=%d%s", session.name, session.name, shown,
                      "NO proof checked (weak)" if self.weak == NO_PROOF else "proof OK", count,
                      self.state.commitments["t"],
                      "" if self.weak == NO_PROOF else "; g^z = T1*h_i^e and c1^z = T2*d^e: OK")
        t = self.state.commitments["t"]
        if count < t:
            self.log.info("opening: %d of t=%d shares, fewer than t: the vault stays closed",
                          count, t)
        elif count == t:
            self.combine_and_open()
        return None

    def combine_and_open(self) -> None:
        """The current opening has just reached t accepted shares: S is those t members.
        Combine their d_i into m, derive the file key and decrypt the vault."""
        opening = self.state.current_opening()
        S = sorted(opening.shares)
        m = combine(int(self.state.vault["c2"], 16),
                    {i: share.d for i, share in opening.shares.items()}, S)
        try:
            plaintext = open_vault(m, bytes.fromhex(self.state.vault["file"]))
        except InvalidTag:
            self.log.warning("opening with S=%s: the vault did NOT open (some d_i is "
                             "not c_1^(s_i); the shares in S were accepted)", S)
            return
        self.log.info("opening with S=%s: lambda_i, D and m computed, file key derived, "
                      "vault opened: %d bytes, sha256=%s", S, len(plaintext),
                      short(sha256(plaintext)))

    def log_complaint(self, session: Session, sig: str) -> None:
        """One line for an accepted complaint. The member is the logged-in one;
        the body is not looked at."""
        i = int(session.name[1:])  # the name is M<number>, checked in the handshake
        stored = self.state.commitments
        if stored is None:
            h_i = f"h_{i} is unknown because no commitments are stored"
        else:
            C = [int(value, 16) for value in stored["C"]]
            h_i = f"h_{i}={short(verification_key(i, C, P, Q))}"
        self.log.warning("%s: received a complaint from member %s: %s reports that its share "
                         "check failed: %s sig=%s", session.name, session.name, session.name,
                         h_i, sig)

    def send_commitments(self, session: Session) -> dict:
        """The reply to an accepted get-commitments request."""
        stored = self.state.commitments
        if stored is None:
            self.log.warning("%s: get-commitments -> nothing sent: nothing uploaded yet",
                             session.name)
            return {"op": "commitments", "ok": False}
        self.log.info("%s: get-commitments received -> sent t=%d n=%d C=[%s] sig=%s",
                      session.name, stored["t"], stored["n"],
                      ", ".join(value[:8] for value in stored["C"]), short_sig(stored["sig"]))
        return {"op": "commitments", **stored}

    def send_vault(self, session: Session) -> dict:
        """The reply to an accepted get-vault request."""
        stored = self.state.vault
        if stored is None:
            self.log.warning("%s: get-vault -> nothing sent: nothing uploaded yet", session.name)
            return {"op": "vault", "ok": False}
        self.log.info("%s: get-vault received -> sent c1=%s c2=%s file=%s (%d bytes) sig=%s",
                      session.name, stored["c1"][:8], stored["c2"][:8], stored["file"][:8],
                      len(stored["file"]) // 2, short_sig(stored["sig"]))
        return {"op": "vault", **stored}


def create_key_pair(directory: Path, log) -> None:
    """The server creates its own key pair; only the public key is shown."""
    public_pem = create_own_key_pair(directory)
    log.info("created own P-256 key pair, public key hash %s (private key stays in %s; "
             "public key written to %s for the founder)", short(sha256(public_pem.encode())),
             directory, directory / PUBLIC_KEY_FILE)


def main() -> None:
    parser = argparse.ArgumentParser(description="Treasury server")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--weak", choices=sorted(WEAKNESS_NAMES | {NO_ENCRYPTION}))
    parser.add_argument("--key-dir", type=Path, default=program_dir("server"),
                        help="folder with private_key.pem and cert.json")
    parser.add_argument("--founder-pub", type=Path, default=None,
                        help="default: <key-dir>/founder.pub")
    parser.add_argument("--keygen", action="store_true",
                        help="create this server's own P-256 key pair in <key-dir> and exit "
                             "(you run this yourself before the founder run; the founder then reads the public key and issues the certificate)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("server")
    if args.keygen:
        create_key_pair(args.key_dir, log)
        return
    if args.weak in SERVER_WEAKNESSES:
        log.warning("WEAK MODE: %s", args.weak)
    elif args.weak:
        log.warning("weakness %s has no effect in the server (Milestone 1)", args.weak)
    identity = load_identity(args.key_dir, args.founder_pub or args.key_dir / "founder.pub")
    server = Server(identity, log, args.host, args.port,
                    args.weak if args.weak in SERVER_WEAKNESSES else None,
                    registrations=args.key_dir / REGISTRATIONS_FILE)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        log.info("stopped")


if __name__ == "__main__":
    main()
