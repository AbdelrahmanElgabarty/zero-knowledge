"""Milestone 1 signed requests and sequence-number replay protection."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """ECDSA-sign canonical_json(request_transcript(...))."""
    transcript = request_transcript(group, name, seq, op, body)
    signature = private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    return {
        "group": group,
        "name": name,
        "seq": seq,
        "op": op,
        "body": body,
        "sig": signature.hex(),
    }


def verify_request(public_key, request: dict, last_sequence: int) -> bool:
    """Verify signature and require seq > last_sequence."""
    required = {"group", "name", "seq", "op", "body", "sig"}
    if not required.issubset(request.keys()):
        return False
    if request["group"] != GROUP:
        return False

    seq = request["seq"]
    if not isinstance(seq, int) or seq <= last_sequence:
        return False

    try:
        signature = bytes.fromhex(request["sig"])
    except ValueError:
        return False

    transcript = request_transcript(request["group"], request["name"], seq,
                                     request["op"], request["body"])
    try:
        public_key.verify(signature, canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True
