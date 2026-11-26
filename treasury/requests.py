"""Milestone 1 signed requests and sequence-number replay protection."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json

REQUEST_FIELDS = {"group", "name", "seq", "op", "body", "sig"}

def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """The signed request: its fields plus an ECDSA signature, in lowercase hex,
    over canonical_json(request_transcript(group, name, seq, op, body))."""
    transcript = request_transcript(group, name, seq, op, body)
    signature = private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    return {"group": group, "name": name, "seq": seq, "op": op, "body": body,
            "sig": signature.hex()}


def verify_request(public_key, request: dict, last_sequence: int) -> bool:
    """True only if the request is well formed, for our GROUP, carries a valid
    ECDSA signature over canonical_json(request_transcript(...)), and its seq
    is strictly greater than last_sequence.

    Bad input of any shape returns False; it never raises.
    """
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        return False
    seq = request["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int) or seq <= last_sequence:
        return False
    if request["group"] != GROUP:
        return False
    if not isinstance(request["name"], str) or not isinstance(request["op"], str):
        return False
    if not isinstance(request["body"], dict) or not isinstance(request["sig"], str):
        return False
    transcript = request_transcript(GROUP, request["name"], seq, request["op"], request["body"])
    try:
        public_key.verify(bytes.fromhex(request["sig"]), canonical_json(transcript),
                          ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True
