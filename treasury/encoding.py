"""Canonical encoding and shared project hash helper."""
import hashlib
import json
import re
from typing import Any

from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .config import GROUP, P, Q


def canonical_json(value: Any) -> bytes:
    """Canonical JSON bytes required for signed/hashed JSON values."""
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("utf-8")


def H(label: str, *values: Any, q: int = Q) -> int:
    """Project challenge hash: H(label, values...) modulo q.

    Integers are represented as lowercase hexadecimal strings, matching the
    project specification. Strings remain strings.
    """
    encoded_values = [v if isinstance(v, str) else format(v, "x") for v in values]
    payload = json.dumps(["ICS505", GROUP, label, *encoded_values],
                         separators=(",", ":")).encode("utf-8")
    return int.from_bytes(hashlib.sha256(payload).digest(), "big") % q


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def to_hex(number: int) -> str:
    """Large numbers travel as lowercase hex strings."""
    return format(number, "x")


def from_hex(text: str) -> int:
    return int(text, 16)


def is_valid_element(u: Any) -> bool:
    """A received group element is accepted only if 1 < u < p and u^q mod p == 1."""
    if isinstance(u, bool) or not isinstance(u, int):
        return False
    return 1 < u < P and pow(u, Q, P) == 1


def short(value: Any) -> str:
    """First 8 hex digits of a value, for log lines."""
    if isinstance(value, int):
        return format(value, "x")[:8]
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()[:8]
    return str(value)[:8]


_HEX = re.compile(r"[0-9a-f]*")


def short_sig(signature: Any) -> str:
    """First 8 hex digits of the value r of a DER ECDSA signature, for log lines.

    The first bytes of a DER signature are its header (30 45 02 21 ...), the
    same for nearly every signature, so they say nothing. r is the first number
    inside it. A signature that is not DER falls back to its raw first 8 hex
    digits; text that is not hex is shown with repr, so a value from the wire
    cannot break or fake a log line. An empty signature gives "".
    """
    if isinstance(signature, str):
        if not _HEX.fullmatch(signature) or len(signature) % 2:
            return repr(signature[:8])
        raw = bytes.fromhex(signature)
    elif isinstance(signature, (bytes, bytearray)):
        raw = bytes(signature)
    else:
        return type(signature).__name__
    try:
        r, _ = decode_dss_signature(raw)
    except ValueError:
        return raw.hex()[:8]
    return format(r, "x")[:8]
