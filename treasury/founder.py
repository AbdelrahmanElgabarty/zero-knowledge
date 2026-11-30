"""Founder setup entry point.

Milestone 1: create the founder key pair and a certificate for the server
and every member. The server and each member create their own P-256 key
pair (python -m treasury.server --keygen / treasury.member --name Mi
--keygen); the founder reads only their public key and signs it:

    python -m treasury.founder --reset --n 4    fresh start, founder key pair
    (each program runs --keygen in its own terminal)
    python -m treasury.founder --n 4            certificates

(Milestone 2, shares and vault, is added later.)
"""
import argparse
import json
import os
import shutil

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import ec

from . import certificates as certs
from .config import (DEFAULT_CERT_EXPIRES, GROUP, MEMBER_NAMES, RUNTIME_DIR,
                     member_names, program_dir, validate_group)
from .encoding import canonical_json, sha256, short, short_sig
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


def founder_key_pair(log, fresh: bool):
    """The founder's own key pair: a new one at a fresh start (or when there
    is none yet), otherwise the one already in runtime/founder."""
    founder_dir = program_dir("founder")
    private_path = founder_dir / "founder_private.pem"
    if not fresh and private_path.exists():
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
                  "python -m treasury.founder --n %d again", ", ".join(problems), n)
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


def main():
    parser = argparse.ArgumentParser(description="Treasury founder setup")
    parser.add_argument("--t", type=int, default=3)
    parser.add_argument("--n", type=int, default=5)
    parser.add_argument("--expires", default=DEFAULT_CERT_EXPIRES,
                        help="certificate expiry date, YYYY-MM-DD")
    parser.add_argument("--reset", action="store_true",
                        help="fresh start: delete all old keys and files and create a new "
                             "founder key pair, then stop. Next, every program runs --keygen; "
                             "then a run without --reset issues the certificates")
    args = parser.parse_args()
    validate_group()
    log = get_logger("founder")
    if not (1 <= args.t <= args.n):
        parser.error("require 1 <= t <= n")
    log.info("setup requested for GROUP %s, threshold t=%d, n=%d", GROUP, args.t, args.n)

    if args.reset:
        reset_runtime(member_names(args.n), log)
        founder_key_pair(log, fresh=True)
        log.info("fresh start done. Next, each program creates its own key pair in its "
                 "own terminal: %s. Then run: python -m treasury.founder --n %d",
                 "; ".join(keygen_command(name) for name in ["server"] + member_names(args.n)),
                 args.n)
        return

    founder_key = founder_key_pair(log, fresh=False)
    if not issue_certificates(founder_key, args.n, args.expires, log):
        raise SystemExit(1)
    log.info("TODO (Milestone 2): shares, commitments, encrypted vault, erase secrets")


if __name__ == "__main__":
    main()
