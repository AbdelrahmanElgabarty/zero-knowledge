"""Shared, non-secret project configuration."""
import secrets
from pathlib import Path

# TODO: Replace this with the numeric student IDs of the whole group,
# sorted from smallest to largest and joined with hyphens.
GROUP = "5-12-23"

HOST = "127.0.0.1"
SERVER_PORT = 5050
MALLORY_PORT = 6000
MAX_FRAME_BYTES = 4 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10
LOG_DIR = Path("runtime") / "logs"
DATA_DIR = Path("runtime") / "data"

# Project parameters. Keep these configurable; do not hard-code t=3 or n=5
# inside protocol algorithms.
DEFAULT_T = 3
DEFAULT_N = 5
MEMBER_NAMES = tuple(f"M{i}" for i in range(1, DEFAULT_N + 1))

WEAKNESS_NAMES = {
    "unsigned-handshake", "fixed-nonce", "short-challenge", "no-nonce",
    "no-proof", "no-share-check", "unsigned-ballots",
}

# RFC 3526 group 14: 2048-bit MODP group. p is a safe prime (p = 2q + 1), so
# g = 4 = 2^2 generates the order-q subgroup of quadratic residues mod p
# (whereas 2 itself generates the full order-2q group).
_P_HEX = """
FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
""".split()
_P_HEX = "".join(_P_HEX)
assert len(_P_HEX) == 512, "RFC3526 group-14 p must be exactly 512 hex digits (2048 bits)"
p = int(_P_HEX, 16)
q = (p - 1) // 2
g = 4


def _is_probable_prime(n: int, rounds: int = 32) -> bool:
    """Miller-Rabin primality test. Not a formal proof, but catches typos."""
    if n < 2:
        return False
    for small in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == small:
            return True
        if n % small == 0:
            return False
    d = n - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


if p.bit_length() != 2048:
    raise RuntimeError("RFC3526 group-14 p must be 2048 bits; check for a typo")
if not _is_probable_prime(q):
    raise RuntimeError("RFC3526 group-14 q = (p-1)/2 failed a primality check; check p for a typo")
assert g != 1 and pow(g, q, p) == 1, "g must generate the order-q subgroup mod p"


def validate_group() -> None:
    if not GROUP or GROUP.startswith("REPLACE-"):
        raise RuntimeError("Set GROUP in treasury/config.py before running the project")
