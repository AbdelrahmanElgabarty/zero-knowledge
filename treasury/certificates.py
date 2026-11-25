"""Milestone 1 certificate structure. Implement signing and verification."""
from dataclasses import dataclass, asdict
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json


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


def create_certificate(founder_private_key, name: str, public_key_pem: str,
                       expires: str) -> Certificate:
    """Sign canonical_json(unsigned_fields) with the founder's ECDSA key."""
    certificate = Certificate(group=GROUP, name=name, public_key=public_key_pem,
                               expires=expires)
    signature = founder_private_key.sign(
        canonical_json(certificate.unsigned_fields()),
        ec.ECDSA(hashes.SHA256()),
    )
    certificate.sig = signature.hex()
    return certificate


def verify_certificate(certificate: dict, founder_public_key, expected_name: str) -> bool:
    """Verify founder signature, GROUP, expected name and expiry date."""
    required = {"group", "name", "public_key", "expires", "sig"}
    if not required.issubset(certificate.keys()):
        return False
    if certificate["group"] != GROUP:
        return False
    if certificate["name"] != expected_name:
        return False

    try:
        expires = datetime.fromisoformat(certificate["expires"])
    except ValueError:
        return False
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    if expires <= datetime.now(timezone.utc):
        return False

    unsigned_fields = {k: v for k, v in certificate.items() if k != "sig"}
    try:
        signature = bytes.fromhex(certificate["sig"])
    except ValueError:
        return False

    try:
        founder_public_key.verify(
            signature,
            canonical_json(unsigned_fields),
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature:
        return False
    return True
