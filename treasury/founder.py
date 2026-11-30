"""Founder setup entry point.

Milestone 1: create the founder key pair and a certificate for the server
and every member. The server and each member create their own P-256 key
pair (python -m treasury.server --keygen / treasury.member --name Mi
--keygen); the founder reads only their public key and signs it.
(Milestone 2, shares and vault, is added later.)
"""
import argparse
import json
import os
import shutil
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates as certs
from .config import (DEFAULT_CERT_EXPIRES, GROUP, MEMBER_NAMES, RUNTIME_DIR,
                     member_names, program_dir, validate_group)
from .encoding import canonical_json, sha256, short
from .logging_utils import get_logger


def _write(path, data) -> None:
    mode = "wb" if isinstance(data, bytes) else "w"
    with open(path, mode) as handle:
        handle.write(data)


def _protect(path) -> None:
    try:
        os.chmod(path, 0o600)  # no effect on Windows, harmless there
    except OSError:
        pass


def reset_runtime(names: list[str], log) -> None:
    """Fresh start: delete every file and folder this program creates."""
    for name in sorted(set(names) | set(MEMBER_NAMES) | {"founder", "server"}):
        folder = program_dir(name)
        if folder.exists():
            shutil.rmtree(folder)
            log.info("reset: deleted old folder %s", folder)
    top_level_pub = RUNTIME_DIR / "founder.pub"
    if top_level_pub.exists():
        top_level_pub.unlink()
        log.info("reset: deleted old %s", top_level_pub)


def program_keygen_command(name: str) -> list[str]:
    """The command with which the server or a member creates its OWN key pair."""
    if name == "server":
        return [sys.executable, "-m", "treasury.server", "--keygen"]
    return [sys.executable, "-m", "treasury.member", "--name", name, "--keygen"]


def run_program_keygen(name: str, log) -> None:
    """Start the program's own key generation as a separate process. The
    private key is created inside that process and written only to its own
    folder; the founder process never holds or reads it."""
    command = program_keygen_command(name)
    log.info("%s has no public key yet: starting its own key generation: %s",
             name, " ".join(["python"] + command[1:]))
    subprocess.run(command, check=True)


def read_public_key(name: str) -> str:
    """The P-256 public key PEM that the program wrote for the founder."""
    pem = (program_dir(name) / certs.PUBLIC_KEY_FILE).read_text(encoding="ascii")
    key = certs.load_public_key(pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        raise ValueError(f"public key of {name} is not a P-256 key")
    return pem


def issue_certificates(n: int, expires: str, log, keygen=run_program_keygen) -> None:
    """Founder key pair, then a certificate for the server and M1..Mn.

    The server and each member create their own key pair (keygen runs their
    own --keygen command when their public key is missing); the founder only
    reads the public key and signs the certificate."""
    founder_dir = program_dir("founder")
    founder_dir.mkdir(parents=True, exist_ok=True)

    founder_key = certs.generate_private_key()
    founder_pub_pem = certs.public_key_to_pem(founder_key.public_key())
    _write(founder_dir / "founder_private.pem", certs.private_key_to_pem(founder_key))
    _protect(founder_dir / "founder_private.pem")
    _write(founder_dir / "founder.pub", founder_pub_pem)
    _write(RUNTIME_DIR / "founder.pub", founder_pub_pem)   # top-level public copy
    log.info("founder key pair created, public key hash %s "
             "(private key stays in %s; public key also at %s)",
             short(sha256(founder_pub_pem.encode())), founder_dir,
             RUNTIME_DIR / "founder.pub")

    for name in ["server"] + member_names(n):
        folder = program_dir(name)
        if not (folder / certs.PUBLIC_KEY_FILE).exists():
            keygen(name, log)
        public_pem = read_public_key(name)
        log.info("received public key of %s: hash %s (from %s)", name,
                 short(sha256(public_pem.encode())), folder / certs.PUBLIC_KEY_FILE)
        cert = certs.create_certificate(founder_key, name, public_pem, expires)

        # Self-check before handing out: the certificate must verify.
        ok, reason = certs.check_certificate(cert.to_dict(), founder_key.public_key(), name)
        if not ok:
            raise RuntimeError(f"freshly issued certificate for {name} failed: {reason}")

        _write(folder / "cert.json", json.dumps(cert.to_dict(), indent=2))
        _write(folder / "founder.pub", founder_pub_pem)

        log.info("issued certificate to %s: group %s, expires %s, public key hash %s, "
                 "signed bytes hash %s, sig %s, written to %s",
                 name, GROUP, expires, short(sha256(public_pem.encode())),
                 short(sha256(canonical_json(cert.unsigned_fields()))),
                 short(bytes.fromhex(cert.sig)), folder)


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--expires", default=DEFAULT_CERT_EXPIRES,
                        help="certificate expiry date, YYYY-MM-DD")
    parser.add_argument("--reset", action="store_true",
                        help="delete old keys/certificates first (fresh start)")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for GROUP %s, threshold t=%d, n=%d", GROUP, args.t, args.n)

    if args.reset:
        reset_runtime(member_names(args.n), log)
    issue_certificates(args.n, args.expires, log)
    log.info("TODO (Milestone 2): shares, commitments, encrypted vault, erase secrets")


if __name__ == "__main__":
    main()