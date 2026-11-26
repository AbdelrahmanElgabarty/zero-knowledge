"""Founder setup entry point.

Milestone 1: create the founder key pair and a certificate for the server
and every member. (Milestone 2, shares and vault, is added later.)
"""
import argparse
import json
import os
import shutil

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


def issue_certificates(n: int, expires: str, log) -> None:
    """Founder key pair, then a certificate for the server and M1..Mn."""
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
        # Stand-in for handing the key over in person: the private key goes
        # only into that program's own folder; the founder keeps no copy.
        key = certs.generate_private_key()
        public_pem = certs.public_key_to_pem(key.public_key())
        cert = certs.create_certificate(founder_key, name, public_pem, expires)

        # Self-check before handing out: the certificate must verify.
        ok, reason = certs.check_certificate(cert.to_dict(), founder_key.public_key(), name)
        if not ok:
            raise RuntimeError(f"freshly issued certificate for {name} failed: {reason}")

        folder = program_dir(name)
        folder.mkdir(parents=True, exist_ok=True)
        _write(folder / "private_key.pem", certs.private_key_to_pem(key))
        _protect(folder / "private_key.pem")
        _write(folder / "cert.json", json.dumps(cert.to_dict(), indent=2))
        _write(folder / "founder.pub", founder_pub_pem)

        log.info("issued certificate to %s: group %s, expires %s, "
                 "signed bytes hash %s, sig %s, written to %s",
                 name, GROUP, expires, short(sha256(canonical_json(cert.unsigned_fields()))),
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