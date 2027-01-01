"""Shared, non-secret project configuration."""
from datetime import date, timedelta
from pathlib import Path

# GROUP = every member's student ID, sorted from smallest to largest,
# joined with "-". It is part of every certificate, hash and signed message.
GROUP = "16003070-16006612-16007284-16008929"

HOST = "127.0.0.1"
SERVER_PORT = 5050
MALLORY_PORT = 6000
MAX_FRAME_BYTES = 4 * 1024 * 1024
SOCKET_TIMEOUT_SECONDS = 10
RUNTIME_DIR = Path("runtime")
LOG_DIR = RUNTIME_DIR / "logs"
DATA_DIR = RUNTIME_DIR / "data"

# Project parameters. Keep these configurable; do not hard-code t=3 or n=5
# inside protocol algorithms.
DEFAULT_T = 3
DEFAULT_N = 5
MEMBER_NAMES = tuple(f"M{i}" for i in range(1, DEFAULT_N + 1))

WEAKNESS_NAMES = {"unsigned-handshake", "no-proof", "no-share-check"}

# ---------------------------------------------------------------------------
# The group used for login and the treasury key.
# P is the 2048-bit prime of RFC 3526, group 14. Q = (P - 1) / 2 is also prime.
# G = 4 generates the subgroup of order Q.
# Exponents are numbers modulo Q; group elements are numbers modulo P.
# ---------------------------------------------------------------------------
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
"""
P = int("".join(_P_HEX.split()), 16)
Q = (P - 1) // 2
G = 4

# Lowercase aliases: other modules (member.py, ...) read config.p / config.q / config.g
p = P
q = Q
g = G

# Certificates expire one year from today unless founder.py is told otherwise.
DEFAULT_CERT_EXPIRES = (date.today() + timedelta(days=365)).isoformat()


def member_names(n: int) -> list[str]:
    """['M1', ..., 'Mn'] for any n (n is a runtime parameter)."""
    return [f"M{i}" for i in range(1, n + 1)]


def program_dir(name: str) -> Path:
    """Private folder of one program: runtime/founder, runtime/server, runtime/M1..."""
    return RUNTIME_DIR / name


def validate_group() -> None:
    if not GROUP or GROUP.startswith("REPLACE-"):
        raise RuntimeError("Set GROUP in treasury/config.py before running the project")
    pieces = GROUP.split("-")
    if not all(piece.isdigit() for piece in pieces):
        raise RuntimeError("GROUP must be numeric student IDs joined with '-'")
    ids = [int(piece) for piece in pieces]
    if ids != sorted(ids) or len(set(ids)) != len(ids):
        raise RuntimeError("GROUP IDs must be sorted from smallest to largest, no repeats")