"""Milestone 3 encrypted yes/no ballots."""
import secrets

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from .encoding import canonical_json


def encrypt_vote(vote: int, public_key: int, p: int, q: int, g: int) -> tuple[int, int]:
    """Exponential ElGamal encryption of v in {0, 1} under vault public key h:
    pick fresh r from secrets in Z_q and return (c1, c2) = (g^r mod p, g^v * h^r mod p)."""
    if type(vote) is not int or vote not in (0, 1):
        raise ValueError("vote must be 0 or 1")
    if type(public_key) is not int or not (1 < public_key < p and pow(public_key, q, p) == 1):
        raise ValueError("public_key is not a valid group element")
    while True:
        r = 1 + secrets.randbelow(q - 1)
        c1 = pow(g, r, p)
        c2 = (pow(g, vote, p) * pow(public_key, r, p)) % p
        if c1 != 1 and c2 != 1:
            return c1, c2


def ballot_transcript(group: str, member_name: str, vote_number: int,
                      c1: str, c2: str) -> list:
    """c1 and c2 are the lowercase hex strings exactly as they are sent."""
    return ["ballot", group, member_name, vote_number, c1, c2]


def sign_ballot(private_key, group: str, member_name: str, vote_number: int,
                c1: str, c2: str) -> str:
    """Sign ["ballot", group, member_name, vote_number, c1, c2] with the member's
    ECDSA P-256 key (c1 and c2 are lowercase hex strings)."""
    transcript = ballot_transcript(group, member_name, vote_number, c1, c2)
    return private_key.sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256())).hex()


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