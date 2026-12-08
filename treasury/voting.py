"""Milestone 3 encrypted yes/no ballots."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


def encrypt_vote(vote: int, public_key: int, p: int, q: int, g: int):
    """TODO: ElGamal-style encryption of v in {0,1}: (g^r, g^v*h^r)."""
    raise NotImplementedError


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: str, c2: str) -> list:
    """c1 and c2 are the lowercase hex strings exactly as they are sent."""
    return ["ballot", group, member_name, vote_number, c1, c2]


def verify_ballot(public_key, group: str, member_name: str, vote_number: int,
                  c1: str, c2: str, signature_hex) -> bool:
    """True only if signature_hex is the member's ECDSA signature over the ballot
    transcript. One ballot per member is enforced by the server, which stores them."""
    if not isinstance(signature_hex, str):
        return False
    transcript = ballot_transcript(group, member_name, vote_number, c1, c2)
    try:
        public_key.verify(bytes.fromhex(signature_hex), canonical_json(transcript),
                          ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True
