"""Milestone 1 certificates: creation and verification."""
import os
from dataclasses import dataclass, asdict
from datetime import date
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json, short, sha256

CERT_FIELDS = {"group", "name", "public_key", "expires", "sig"}


@dataclass
class Certificate:
    group: str
    name: str
    public_key: str
    expires: str
    sig: str = ""

    def unsigned_fields(self) -> dict:
        return {k: v for k, v in asdict(self).items() if k != "sig"}

    def to_dict(self) -> dict:
        return asdict(self)


# ----------------------------- key helpers ---------------------------------

def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def private_key_to_pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def public_key_to_pem(key: ec.EllipticCurvePublicKey) -> str:
    return key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


PRIVATE_KEY_FILE = "private_key.pem"   # never leaves its owner's folder
PUBLIC_KEY_FILE = "public_key.pem"     # what the founder reads to issue the certificate


def create_own_key_pair(folder: Path) -> str:
    """Run by the server or a member for itself: create a fresh P-256 key pair
    in its own folder. The private key is written owner-readable only (where
    supported) and is never returned; only the public key PEM is."""
    folder.mkdir(parents=True, exist_ok=True)
    key = generate_private_key()
    private_path = folder / PRIVATE_KEY_FILE
    descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(private_key_to_pem(key))
    public_pem = public_key_to_pem(key.public_key())
    (folder / PUBLIC_KEY_FILE).write_text(public_pem, encoding="ascii")
    (folder / "cert.json").unlink(missing_ok=True)  # an old certificate names an old key
    del key
    return public_pem


def load_private_key(pem) -> ec.EllipticCurvePrivateKey:
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    return serialization.load_pem_private_key(data, password=None)


def load_public_key(pem) -> ec.EllipticCurvePublicKey:
    data = pem.encode("ascii") if isinstance(pem, str) else pem
    return serialization.load_pem_public_key(data)


# ------------------------------ certificates -------------------------------

def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str) -> Certificate:
    """Sign canonical_json(unsigned_fields) with the founder's ECDSA key."""
    date.fromisoformat(expires)  # refuse a badly formatted date right away
    cert = Certificate(group=GROUP, name=name, public_key=public_key_pem,
                       expires=expires)
    signature = founder_private_key.sign(
        canonical_json(cert.unsigned_fields()), ec.ECDSA(hashes.SHA256()))
    cert.sig = signature.hex()
    return cert


def check_certificate(certificate, founder_public_key, expected_name: str,
                      today: date | None = None) -> tuple[bool, str]:
    """Return (accepted, reason). The reason is meant for the program log."""
    today = today or date.today()

    # 1. Shape: exactly the five fields, all text.
    if not isinstance(certificate, dict) or set(certificate) != CERT_FIELDS:
        return False, "malformed certificate (wrong set of fields)"
    if not all(isinstance(v, str) for v in certificate.values()):
        return False, "malformed certificate (non-text field)"

    # 2. The founder's signature over the other four fields.
    unsigned = {k: v for k, v in certificate.items() if k != "sig"}
    message = canonical_json(unsigned)
    try:
        founder_public_key.verify(bytes.fromhex(certificate["sig"]), message,
                                  ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False, f"founder signature INVALID (msg hash {short(sha256(message))})"

    # 3. Group, name, expiry.
    if certificate["group"] != GROUP:
        return False, f"group mismatch: got {certificate['group']}, expected {GROUP}"
    if certificate["name"] != expected_name:
        return False, f"name mismatch: got {certificate['name']}, expected {expected_name}"
    try:
        expires = date.fromisoformat(certificate["expires"])
    except ValueError:
        return False, "malformed expiry date"
    if today > expires:
        return False, f"certificate EXPIRED on {certificate['expires']}"

    # 4. The certified key must be a readable P-256 public key.
    try:
        key = load_public_key(certificate["public_key"])
    except ValueError:
        return False, "public key unreadable"
    if not isinstance(key, ec.EllipticCurvePublicKey) or key.curve.name != "secp256r1":
        return False, "public key is not a P-256 key"

    return True, (f"certificate OK (group {GROUP}, name {expected_name}, "
                  f"expires {certificate['expires']}), signature OK")


def verify_certificate(certificate: dict, founder_public_key, expected_name: str,
                       today: date | None = None) -> bool:
    """Verify founder signature, GROUP, expected name and expiry date."""
    return check_certificate(certificate, founder_public_key, expected_name, today)[0]