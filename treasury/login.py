"""Milestone 1 proof-of-knowledge login."""
from .encoding import H


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """TODO: choose x_M in Z_q and return (secret x_M, public X_M=g^x_M mod p)."""
    raise NotImplementedError


def make_interactive_response(x_M: int, challenge: int, q: int) -> tuple[int, int]:
    """TODO: produce fresh R=g^k and z=k+e*x_M mod q."""
    raise NotImplementedError


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """Check R, X_M are valid group elements and g^z = R * X_M^e mod p."""
    if not (1 < R < p and pow(R, q, p) == 1):
        return False
    if not (1 < X_M < p and pow(X_M, q, p) == 1):
        return False
    return pow(g, z, p) == (R * pow(X_M, e, p)) % p


def make_noninteractive_response(*args, **kwargs):
    """TODO: implement non_interactive response"""
    raise NotImplementedError


def verify_noninteractive_login(name: str, X_M: int, N: int, R: int, z: int,
                                 p: int, q: int, g: int, used_nonces: set) -> bool:
    """Verify a Fiat-Shamir non-interactive login proof.

    The server picks a fresh random N and sends it to the member; the member
    recomputes e = H("login", name, X_M, R, N) itself (no round trip for e).
    `used_nonces` is the server's own set of N values already accepted for
    this member; a given N is accepted at most once.
    """
    if N in used_nonces:
        return False
    if not (1 < R < p and pow(R, q, p) == 1):
        return False
    if not (1 < X_M < p and pow(X_M, q, p) == 1):
        return False

    e = H("login", name, X_M, R, N, q=q)
    if pow(g, z, p) != (R * pow(X_M, e, p)) % p:
        return False

    used_nonces.add(N)
    return True
