"""Milestone 1 secure channel. The baseline TCP layer is in framing.py/network.py."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .encoding import canonical_json, sha256


class ChannelError(Exception):
    """Raised on any frame the receiver must reject: bad counter or bad tag."""


def generate_p256_keypair() -> ec.EllipticCurvePrivateKey:
    """Generate a fresh P-256 private key (public key via .public_key())."""
    return ec.generate_private_key(ec.SECP256R1())


def public_key_to_hex(public_key: ec.EllipticCurvePublicKey) -> str:
    """Hex of the uncompressed point, as the handshake transcript requires."""
    return public_key.public_bytes(
        serialization.Encoding.X962,
        serialization.PublicFormat.UncompressedPoint,
    ).hex()


def public_key_from_hex(point_hex: str) -> ec.EllipticCurvePublicKey:
    """Inverse of public_key_to_hex — parse a received X/Y back into a point."""
    # The handout says hex of the UNCOMPRESSED point: 0x04 then x and y (65 bytes).
    if not isinstance(point_hex, str) or len(point_hex) != 130 or point_hex[:2] != "04":
        raise ValueError("not the hex of an uncompressed P-256 point")
    return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(point_hex))


def build_handshake_transcript(member_name: str, X_hex: str, Y_hex: str) -> list:
    """Return the exact transcript list specified in the project handout."""
    from .config import GROUP
    return ["hs", GROUP, member_name, X_hex, Y_hex]


def derive_directional_keys(shared_secret: bytes, member_name: str,
                             X_hex: str, Y_hex: str) -> tuple[bytes, bytes]:
    """HKDF-SHA256, no salt, info = "ICS505|"+GROUP+"|channel|" + SHA256(canonical(transcript)).

    Returns (member_to_server_key, server_to_member_key) in that fixed order —
    both sides call this the same way and pick send_key/receive_key themselves:
    the member uses (send=member_to_server, receive=server_to_member), the
    server uses the opposite.
    """
    from .config import GROUP
    transcript = build_handshake_transcript(member_name, X_hex, Y_hex)
    info = f"ICS505|{GROUP}|channel|".encode() + sha256(canonical_json(transcript))
    okm = HKDF(algorithm=hashes.SHA256(), length=64, salt=None, info=info).derive(shared_secret)
    return okm[:32], okm[32:]


class SecureChannel:
    """AES-256-GCM frames with strict per-direction monotonic nonce counters.

    Frame on the wire: 12-byte big-endian counter nonce || ciphertext+tag.
    encrypt() always uses the next counter value; decrypt() rejects any frame
    whose counter isn't exactly the next expected value, or whose tag fails —
    both cases raise ChannelError so the caller closes the connection.
    """
    def __init__(self, send_key: bytes, receive_key: bytes):
        self.send_key = send_key
        self.receive_key = receive_key
        self.send_counter = 0
        self.receive_counter = 0
        self._sender = AESGCM(send_key)
        self._receiver = AESGCM(receive_key)

    def encrypt(self, plaintext: bytes) -> bytes:
        nonce = self.send_counter.to_bytes(12, "big")
        ciphertext = self._sender.encrypt(nonce, plaintext, None)
        self.send_counter += 1
        return nonce + ciphertext

    def decrypt(self, frame: bytes) -> bytes:
        if len(frame) < 12:
            raise ChannelError("frame shorter than the nonce")
        nonce, ciphertext = frame[:12], frame[12:]
        counter = int.from_bytes(nonce, "big")
        if counter != self.receive_counter:
            raise ChannelError(f"unexpected counter: got {counter}, expected {self.receive_counter}")
        try:
            plaintext = self._receiver.decrypt(nonce, ciphertext, None)
        except Exception as exc:
            raise ChannelError("decryption failed") from exc
        self.receive_counter += 1
        return plaintext
