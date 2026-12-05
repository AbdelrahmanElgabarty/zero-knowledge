"""Founder setup entry point.

Phase 1 (certificates):
    python -m treasury.founder [--n N]

Phase 2 (Milestone 2 vault setup, after the server is running):
    python -m treasury.founder --vault --t T --n N
"""
import argparse
import json
import os
import secrets

import socket

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates as certs, framing
from .config import (DEFAULT_CERT_EXPIRES, DEFAULT_N, DEFAULT_T, G, GROUP,
                     HOST, P, Q, RUNTIME_DIR, SERVER_PORT,
                     SOCKET_TIMEOUT_SECONDS, member_names, program_dir,
                     validate_group)
from .encoding import canonical_json, sha256, short, short_sig, to_hex
from .logging_utils import get_logger
from .member import Identity, do_handshake
from .sharing import make_commitments, make_shares

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates as certs
from .config import (DEFAULT_CERT_EXPIRES, DEFAULT_N, DEFAULT_T, GROUP, Q,
                     RUNTIME_DIR, member_names, program_dir, validate_group)
from .encoding import canonical_json, sha256, short, short_sig, to_hex
from .logging_utils import get_logger
from .sharing import make_shares

SHARE_FILE = "share.json"


def _write(path, data) -> None:
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as handle:
        handle.write(data)


def _protect(path) -> None:
    try:
        os.chmod(path, 0o600)  # no effect on Windows, harmless there
    except OSError:
        pass


def keygen_command(name: str) -> str:
    """The command with which the server or a member creates its OWN key pair."""
    if name == "server":
        return "python -m treasury.server --keygen"
    return f"python -m treasury.member --name {name} --keygen"


def read_public_key(name: str) -> tuple[str | None, str]:
    """(public key PEM, "") from runtime/<name>/public_key.pem, or (None, why)
    when the file is missing or does not hold a P-256 public key in PEM."""
    path = program_dir(name) / certs.PUBLIC_KEY_FILE
    if not path.exists():
        return None, f"{path} is missing: run {keygen_command(name)}"
    try:
        key = certs.load_public_key(path.read_bytes())
    except (ValueError, TypeError, UnsupportedAlgorithm):
        return None, f"{path} is not a PEM public key"
    if not isinstance(key, ec.EllipticCurvePublicKey):
        return None, f"{path} is not an elliptic-curve key ({type(key).__name__})"
    if key.curve.name != "secp256r1":
        return None, f"{path} is not a P-256 key (curve {key.curve.name})"
    return certs.public_key_to_pem(key), ""


def founder_key_pair(log):
    """The founder's own key pair: the one already in runtime/founder if there
    is one, otherwise a new one (the first run after a fresh start)."""
    founder_dir = program_dir("founder")
    private_path = founder_dir / "founder_private.pem"
    if private_path.exists():
        founder_key = certs.load_private_key(private_path.read_bytes())
        pub_pem = certs.public_key_to_pem(founder_key.public_key())
        log.info("founder key pair loaded, public key hash %s (from %s)",
                 short(sha256(pub_pem.encode())), founder_dir)
        return founder_key
    founder_dir.mkdir(parents=True, exist_ok=True)
    founder_key = certs.generate_private_key()
    pub_pem = certs.public_key_to_pem(founder_key.public_key())
    _write(private_path, certs.private_key_to_pem(founder_key))
    _protect(private_path)
    _write(founder_dir / "founder.pub", pub_pem)
    _write(RUNTIME_DIR / "founder.pub", pub_pem)   # top-level public copy
    log.info("founder key pair created, public key hash %s "
             "(private key stays in %s; public key also at %s)",
             short(sha256(pub_pem.encode())), founder_dir, RUNTIME_DIR / "founder.pub")
    return founder_key


def issue_certificates(founder_key, n: int, expires: str, log) -> bool:
    """A certificate for the server and M1..Mn, from the public keys they made.

    The server and each member create their own key pair with --keygen; the
    founder reads only public_key.pem. Every key is checked first: if any is
    missing or bad, each problem is logged and no certificate is written, so
    the setup is never half done. True if every certificate was issued."""
    names = ["server"] + member_names(n)
    public_keys, problems = {}, []
    for name in names:
        public_pem, why = read_public_key(name)
        if public_pem is None:
            problems.append(name)
            log.error("no certificate for %s: %s", name, why)
            continue
        public_keys[name] = public_pem
        log.info("received public key of %s: hash %s (from %s)", name,
                 short(sha256(public_pem.encode())), program_dir(name) / certs.PUBLIC_KEY_FILE)
    if problems:
        log.error("setup NOT done, no certificate written: fix %s, then run "
                  "python -m treasury.founder --n %d again (the founder key pair "
                  "is kept)", ", ".join(problems), n)
        return False

    founder_pub_pem = certs.public_key_to_pem(founder_key.public_key())
    for name in names:
        folder = program_dir(name)
        cert = certs.create_certificate(founder_key, name, public_keys[name], expires)

        # Self-check before handing out: the certificate must verify.
        ok, reason = certs.check_certificate(cert.to_dict(), founder_key.public_key(), name)
        if not ok:
            raise RuntimeError(f"freshly issued certificate for {name} failed: {reason}")

        _write(folder / "cert.json", json.dumps(cert.to_dict(), indent=2))
        _write(folder / "founder.pub", founder_pub_pem)

        log.info("issued certificate to %s: group %s, expires %s, public key hash %s, "
                 "signed bytes hash %s, sig %s, written to %s",
                 name, GROUP, expires, short(sha256(public_keys[name].encode())),
                 short(sha256(canonical_json(cert.unsigned_fields()))),
                 short_sig(cert.sig), folder)
    return True


def distribute_shares(t: int, n: int, log) -> list[int]:
    """Pick random s in Z_q, split into n shares (threshold t), and write each
    member's private share file runtime/Mi/share.json.

    Returns the polynomial coefficients in memory only (never written to disk
    or logged) for the commitment step.
    """
    if not (1 <= t <= n):
        raise ValueError(f"require 1 <= t <= n, got t={t}, n={n}")
    secret = 1 + secrets.randbelow(Q - 1)
    coefficients, shares = make_shares(secret, t, n, Q)
    for index, share in enumerate(shares, start=1):
        name = f"M{index}"
        folder = program_dir(name)
        folder.mkdir(parents=True, exist_ok=True)
        share_path = folder / SHARE_FILE
        payload = {
            "group": GROUP,
            "index": index,
            "name": name,
            "share": to_hex(share),
        }
        _write(share_path, json.dumps(payload, indent=2))
        _protect(share_path)
        log.info("share %d written for %s to %s (private, value not logged)",
                 index, name, share_path)
    return coefficients

def issue_founder_certificate(founder_key, expires: str, log) -> dict:
    """Issue the founder's own self-signed certificate at runtime/founder/cert.json."""
    folder = program_dir("founder")
    founder_pub_pem = certs.public_key_to_pem(founder_key.public_key())
    cert = certs.create_certificate(founder_key, "founder", founder_pub_pem, expires)
    ok, reason = certs.check_certificate(cert.to_dict(), founder_key.public_key(), "founder")
    if not ok:
        raise RuntimeError(f"freshly issued certificate for founder failed: {reason}")
    _write(folder / "cert.json", json.dumps(cert.to_dict(), indent=2))
    log.info("issued certificate to founder: group %s, expires %s, public key hash %s, "
             "signed bytes hash %s, sig %s, written to %s",
             GROUP, expires, short(sha256(founder_pub_pem.encode())),
             short(sha256(canonical_json(cert.unsigned_fields()))),
             short_sig(cert.sig), folder)
    return cert.to_dict()


def sign_commitments(founder_key, t: int, n: int, commitments: list[int]) -> dict:
    """Build and sign the upload-commitments message per the settled design."""
    c_hex = [to_hex(c) for c in commitments]
    signed_bytes = canonical_json(["commitments", GROUP, t, n, c_hex])
    sig = founder_key.sign(signed_bytes, ec.ECDSA(hashes.SHA256())).hex()
    return {
        "op": "upload-commitments",
        "t": t,
        "n": n,
        "C": c_hex,
        "sig": sig,
    }


def verify_commitments_signature(founder_public_key, t: int, n: int,
                                 c_hex: list[str], sig_hex: str) -> bool:
    """Verify the founder's ECDSA signature on ["commitments", GROUP, t, n, C]."""
    signed_bytes = canonical_json(["commitments", GROUP, t, n, c_hex])
    try:
        founder_public_key.verify(bytes.fromhex(sig_hex), signed_bytes,
                                  ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


class FounderClient:
    """Authenticated, encrypted connection from the founder to the server."""

    def __init__(self, founder_key, founder_cert: dict, host: str, port: int, log):
        self.identity = Identity(
            name="founder",
            private_key=founder_key,
            certificate=founder_cert,
            founder_public_key=founder_key.public_key(),
        )
        self.host = host
        self.port = port
        self.log = log
        self.sock: socket.socket | None = None
        self.channel = None

    def __enter__(self) -> "FounderClient":
        self.sock = socket.create_connection((self.host, self.port),
                                             timeout=SOCKET_TIMEOUT_SECONDS)
        self.log.info("connected to server %s:%d", self.host, self.port)
        try:
            self.channel = do_handshake(self.sock, self.identity, self.log)
        except BaseException:
            self.close()
            raise
        self.log.info("channel: founder handshake OK, AES-256-GCM on")
        return self

    def __exit__(self, *exc_info) -> None:
        self.close()

    def close(self) -> None:
        self.channel = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None

    def exchange(self, message: dict, expected_op: str) -> dict:
        payload = json.dumps(message, separators=(",", ":")).encode("utf-8")
        framing.send_bytes(self.sock, self.channel.encrypt(payload))
        frame = framing.recv_bytes(self.sock)
        if frame is None:
            raise RuntimeError("server closed the connection")
        reply = json.loads(self.channel.decrypt(frame))
        if not isinstance(reply, dict) or reply.get("op") != expected_op:
            raise RuntimeError(f"expected {expected_op}, server sent {reply!r}")
        return reply


def upload_commitments(client: FounderClient, founder_key, t: int, n: int,
                       coefficients: list[int], log) -> list[int]:
    """Compute C_k = g^(a_k) mod p, sign them, and upload to the server."""
    commitments = make_commitments(coefficients, P, G)
    message = sign_commitments(founder_key, t, n, commitments)
    reply = client.exchange(message, "upload-result")
    ok = reply.get("ok") is True
    c_preview = ", ".join(f"C_{k}={short(c)}" for k, c in enumerate(commitments))
    log.info("upload-commitments (t=%d, n=%d, %s, sig=%s): %s",
             t, n, c_preview, short_sig(message["sig"]),
             "ACCEPTED" if ok else "REJECTED")
    if not ok:
        raise RuntimeError("server rejected upload-commitments")
    return commitments

def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=DEFAULT_T)
    parser.add_argument("--n", type=int, default=DEFAULT_N)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=SERVER_PORT)
    parser.add_argument("--expires", default=DEFAULT_CERT_EXPIRES,
                        help="certificate expiry date, YYYY-MM-DD")
    parser.add_argument("--vault", action="store_true",
                        help="Phase 2: generate shares, upload commitments and vault")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for GROUP %s, threshold t=%d, n=%d", GROUP, args.t, args.n)

    founder_key = founder_key_pair(log)
    if args.vault:
        cert_path = program_dir("founder") / "cert.json"
        if not cert_path.exists():
            log.error("missing %s: run Phase 1 (python -m treasury.founder) first", cert_path)
            raise SystemExit(1)
        founder_cert = json.loads(cert_path.read_text(encoding="utf-8"))
        coefficients = distribute_shares(args.t, args.n, log)
        with FounderClient(founder_key, founder_cert, args.host, args.port, log) as client:
            upload_commitments(client, founder_key, args.t, args.n, coefficients, log)
        log.info("TODO (M2-11..M2-12): create/upload vault, erase secrets")
        return

    if not issue_certificates(founder_key, args.n, args.expires, log):
        raise SystemExit(1)
    issue_founder_certificate(founder_key, args.expires, log)

if __name__ == "__main__":
    main()