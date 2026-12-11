"""Founder setup entry point.

Phase 1 (certificates):
    python -m treasury.founder [--n N]

Phase 2 (Milestone 2 vault setup, after the server is running):
    python -m treasury.founder --vault --t T --n N [--vault-file PATH] [--cheat M4]
"""
import argparse
import gc
import json
import os
import secrets
import socket
from pathlib import Path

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
from .sharing import make_commitments, make_shares, vault_public_key
from .vault import new_vault

SHARE_FILE = "share.json"
DEFAULT_VAULT_CONTENT = b"ICS505 Treasury Vault Secret: Club emergency reserve transfer code 4921.\n"
NO_SHARE_CHECK = "no-share-check"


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
    """A certificate for the server and M1..Mn, from the public keys they made."""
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


def distribute_shares(t: int, n: int, log, weak: str | None = None,
                      accept=None, cheat: bool = False) -> list[int]:
    """Pick random s in Z_q, split into n shares (threshold t), and write each
    member's private share file runtime/Mi/share.json.

    accept(coefficients), if given, runs before any file is written; if it raises,
    the share files on disk are left as they were.

    With cheat (--cheat M4, bonus attack A6; --weak no-share-check does the
    same), M4 receives a bad share (s_4 + 1 mod q) while the real polynomial
    coefficients are returned for the commitments.
    """
    if not (1 <= t <= n):
        raise ValueError(f"require 1 <= t <= n, got t={t}, n={n}")
    secret = 1 + secrets.randbelow(Q - 1)
    coefficients, shares = make_shares(secret, t, n, Q)
    if accept is not None:
        try:
            accept(coefficients)
        except BaseException:
            _erase_int_list(coefficients)
            raise
    if weak == NO_SHARE_CHECK:
        log.warning("WEAK MODE: no-share-check — giving M4 a bad share "
                    "(s_4 + 1 mod q) while keeping real commitments")
    elif cheat:
        log.warning("CHEATING (--cheat M4): giving M4 a bad share "
                    "(s_4 + 1 mod q) while keeping real commitments")
    bad_m4 = cheat or weak == NO_SHARE_CHECK
    for index, share in enumerate(shares, start=1):
        written_share = (share + 1) % Q if (bad_m4 and index == 4) else share
        name = f"M{index}"
        folder = program_dir(name)
        folder.mkdir(parents=True, exist_ok=True)
        share_path = folder / SHARE_FILE
        payload = {
            "group": GROUP,
            "index": index,
            "name": name,
            "share": to_hex(written_share),
        }
        _write(share_path, json.dumps(payload, indent=2))
        _protect(share_path)
        log.info("share %d written for %s to %s (private, value not logged)",
                 index, name, share_path)
    return coefficients


def sign_commitments(founder_key, t: int, n: int, commitments: list[int]) -> dict:
    """Build and sign the upload-commitments message."""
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


def sign_vault(founder_key, c1: int, c2: int, encrypted_file: bytes) -> dict:
    """Build and sign the upload-vault message: the founder signs the canonical
    bytes of ["vault", GROUP, c1, c2, file], with the encrypted file as hex."""
    c1_hex = to_hex(c1)
    c2_hex = to_hex(c2)
    signed_bytes = canonical_json(["vault", GROUP, c1_hex, c2_hex, encrypted_file.hex()])
    sig = founder_key.sign(signed_bytes, ec.ECDSA(hashes.SHA256())).hex()
    return {
        "op": "upload-vault",
        "c1": c1_hex,
        "c2": c2_hex,
        "file": encrypted_file.hex(),
        "sig": sig,
    }


def verify_vault_signature(founder_public_key, c1_hex: str, c2_hex: str,
                           encrypted_file: bytes, sig_hex: str) -> bool:
    """Verify the founder's ECDSA signature on ["vault", GROUP, c1, c2, file]."""
    signed_bytes = canonical_json(["vault", GROUP, c1_hex, c2_hex, encrypted_file.hex()])
    try:
        founder_public_key.verify(bytes.fromhex(sig_hex), signed_bytes,
                                  ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def send_upload(sock: socket.socket, message: dict) -> dict:
    """Send one signed founder upload as a plain JSON frame and read the plain reply."""
    framing.send_json(sock, message)
    reply = framing.recv_json(sock)
    if reply is None:
        raise RuntimeError("server closed the connection")
    if not isinstance(reply, dict) or reply.get("op") != "upload-result":
        raise RuntimeError(f"expected upload-result, server sent {reply!r}")
    return reply


def upload_commitments(sock: socket.socket, founder_key, t: int, n: int,
                       coefficients: list[int], log) -> list[int]:
    """Compute C_k = g^(a_k) mod p, sign them, and upload as a plain JSON frame."""
    commitments = make_commitments(coefficients, P, G)
    message = sign_commitments(founder_key, t, n, commitments)
    reply = send_upload(sock, message)
    ok = reply.get("ok") is True
    c_preview = ", ".join(f"C_{k}={short(c)}" for k, c in enumerate(commitments))
    log.info("upload-commitments (t=%d, n=%d, %s, sig=%s): %s",
             t, n, c_preview, short_sig(message["sig"]),
             "ACCEPTED" if ok else "REJECTED")
    if not ok:
        raise RuntimeError("server rejected upload-commitments")
    return commitments


def create_and_upload_vault(sock: socket.socket, founder_key, h: int,
                            plaintext: bytes, log) -> tuple[int, int, bytes]:
    """Create the encrypted vault under h = C_0 and upload (c1, c2, file) over
    the same plain founder connection."""
    c1, c2, encrypted_file = new_vault(h, plaintext)
    message = sign_vault(founder_key, c1, c2, encrypted_file)
    reply = send_upload(sock, message)
    ok = reply.get("ok") is True
    log.info("upload-vault (c1=%s, c2=%s, file=%s (%d bytes), sig=%s): %s",
             short(c1), short(c2), encrypted_file.hex()[:8], len(encrypted_file),
             short_sig(message["sig"]), "ACCEPTED" if ok else "REJECTED")
    if not ok:
        raise RuntimeError("server rejected upload-vault")
    return c1, c2, encrypted_file


def _erase_int_list(values: list[int] | None) -> None:
    if values is not None:
        for idx in range(len(values)):
            values[idx] = 0
        values.clear()


def run_vault_setup(founder_key, t: int, n: int, host: str, port: int,
                    plaintext: bytes, log, weak: str | None = None,
                    cheat: bool = False) -> None:
    """Full Phase 2 setup: commitments -> shares (written only once the server has
    accepted the commitments) -> vault -> erase s, a_i, u, r."""
    coefficients: list[int] | None = None
    try:
        with socket.create_connection((host, port),
                                      timeout=SOCKET_TIMEOUT_SECONDS) as sock:
            commitments: list[int] = []

            def upload(values: list[int]) -> None:
                commitments.extend(upload_commitments(sock, founder_key, t, n, values, log))

            coefficients = distribute_shares(t, n, log, weak=weak, accept=upload, cheat=cheat)
            create_and_upload_vault(sock, founder_key, vault_public_key(commitments), plaintext, log)
    finally:
        # s and a_1..a_(t-1) are overwritten and cleared here; u, m, and r are
        # local to vault.new_vault() and already out of scope once it returns.
        _erase_int_list(coefficients)
        coefficients = None
        del coefficients
        gc.collect()
        if t == 1:
            names = "s"
        elif t == 2:
            names = "s, a_1"
        else:
            names = f"s, a_1..a_{t - 1}"
        log.info("erased setup secrets (%s, u, r); none remain in memory or on disk", names)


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
    parser.add_argument("--vault-file", type=Path, default=None,
                        help="optional file to encrypt into the vault")
    parser.add_argument("--weak", choices=[NO_SHARE_CHECK], default=None,
                        help="weak demo mode: no-share-check gives M4 a bad share (A6)")
    parser.add_argument("--cheat", choices=["M4"],
                        help="attack A6: the dishonest founder gives M4 a bad share")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for GROUP %s, threshold t=%d, n=%d", GROUP, args.t, args.n)

    founder_key = founder_key_pair(log)
    if args.vault:
        plaintext = args.vault_file.read_bytes() if args.vault_file else DEFAULT_VAULT_CONTENT
        run_vault_setup(founder_key, args.t, args.n, args.host, args.port,
                        plaintext, log, weak=args.weak, cheat=args.cheat is not None)
        return

    if not issue_certificates(founder_key, args.n, args.expires, log):
        raise SystemExit(1)


if __name__ == "__main__":
    main()