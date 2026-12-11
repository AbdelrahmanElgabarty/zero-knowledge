"""Milestone 1 signed requests and sequence-number replay protection."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .config import GROUP
from .encoding import canonical_json, sha256, short_sig

# On the wire a request is exactly these fields. The member name and GROUP are
# only in the signed transcript, never in the message: the server takes the
# name from the logged-in session.
REQUEST_FIELDS = {"op", "seq", "body", "sig"}

# The request is the whole message, so its own op sits at the top level. These op
# names are reserved for the control messages (register and the logins) and are
# never requests: a message with one of them is handled as that control message.
CONTROL_OPS = frozenset({"register", "login-interactive", "login-proof",
                         "login-noninteractive-start", "login-noninteractive-proof"})


def request_transcript(group: str, name: str, seq: int, op: str, body: dict) -> list:
    return ["request", group, name, seq, op, body]


def sign_request(private_key, group: str, name: str, seq: int, op: str, body: dict) -> dict:
    """The wire request {"op", "seq", "body", "sig"}. sig is an ECDSA signature,
    in lowercase hex, over canonical_json(request_transcript(group, name, seq, op, body));
    group and name are signed but not sent."""
    transcript = request_transcript(group, name, seq, op, body)
    signature = private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
    return {"op": op, "seq": seq, "body": body, "sig": signature.hex()}


def verify_request(public_key, name: str, request: dict, last_sequence: int) -> bool:
    """True only if the request has exactly the fields op, seq, body, sig, carries a
    valid ECDSA signature over canonical_json(request_transcript(GROUP, name, ...)),
    and its seq is strictly greater than last_sequence.

    `name` is the member the server logged in on this connection. Bad input of
    any shape returns False; it never raises.
    """
    return request_problem(public_key, name, request, last_sequence) is None


def request_problem(public_key, name: str, request: dict, last_sequence: int) -> str | None:
    """None if verify_request would accept the request, else which check failed,
    with the values involved, for the log."""
    if not isinstance(request, dict) or set(request) != REQUEST_FIELDS:
        return "format check failed: the fields are not exactly op, seq, body, sig"
    seq = request["seq"]
    if isinstance(seq, bool) or not isinstance(seq, int):
        return "format check failed: seq is not an integer"
    if seq <= last_sequence:
        return (f"seq check failed: seq={seq!s:.30} is not larger than the last "
                f"accepted seq={last_sequence!s:.30}")
    if not isinstance(request["op"], str) or not isinstance(request["body"], dict):
        return "format check failed: op is not a string or body is not an object"
    if not isinstance(request["sig"], str):
        return "format check failed: sig is not a string"
    signed = canonical_json(request_transcript(GROUP, name, seq, request["op"], request["body"]))
    try:
        public_key.verify(bytes.fromhex(request["sig"]), signed, ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return (f"signature check failed: sig={short_sig(request['sig'])} does not match "
                f"signed bytes hash={sha256(signed).hex()[:8]}")
    return None
