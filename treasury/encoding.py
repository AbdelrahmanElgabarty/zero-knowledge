"""Canonical encoding and shared project hash helper."""
import hashlib
import json
from typing import Any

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