"""Milestone 2, Nourine (M2-08): vault crypto.
Vault = ElGamal encryption of a random group element m under the vault public key h.
File key = HKDF-SHA256(m), salt = GROUP, info = b"ICS505-vault-file-key"; cipher = AES-256-GCM.
Blob layout: 12-byte nonce || ciphertext+tag.   GROUP is also the GCM associated data.
"""
import secrets

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# >>> edit this import if the starter names differ <<<
from treasury.config import GROUP, g, p, q

_INFO = b"ICS505-vault-file-key"
_PBYTES = (p.bit_length() + 7) // 8


def file_key(m: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=GROUP.encode(),
                info=_INFO).derive(m.to_bytes(_PBYTES, "big"))


def new_vault(h: int, plaintext: bytes):
    """Founder: returns (c1, c2, blob). u, m and r exist only inside this function and are
    gone when it returns, so the founder keeps nothing that opens the vault."""
    u = secrets.randbelow(q - 1) + 1
    m = pow(g, u, p)
    r = secrets.randbelow(q - 1) + 1
    c1, c2 = pow(g, r, p), m * pow(h, r, p) % p
    nonce = secrets.token_bytes(12)
    blob = nonce + AESGCM(file_key(m)).encrypt(nonce, plaintext, GROUP.encode())
    return c1, c2, blob


def open_vault(m: int, blob: bytes) -> bytes:
    """Server: raises cryptography.exceptions.InvalidTag when m is wrong."""
    return AESGCM(file_key(m)).decrypt(blob[:12], blob[12:], GROUP.encode())
