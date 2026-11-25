"""Milestone 1 proof-of-knowledge login."""
import secrets

from .encoding import H


def _random_exponent(q: int) -> int:
    """Uniform secret exponent in 1..q-1."""
    return secrets.randbelow(q - 1) + 1


def register_login_secret(name: str, p: int, q: int, g: int) -> tuple[int, int]:
    """Pick a fresh login secret; return (secret x_M, public X_M = g^x_M mod p).

    x_M comes from 1..q-1: x_M = 0 would give X_M = 1, which is not an
    acceptable group element (the rule is 1 < u < p). `name` is only the owner
    of the secret; it is bound into the login hash, not into X_M.
    """
    x_M = _random_exponent(q)
    return x_M, pow(g, x_M, p)


def make_interactive_commitment(p: int, q: int, g: int) -> tuple[int, int]:
    """First move of the interactive login: return (secret k, R = g^k mod p).

    R must be sent before the server picks e, so this is a separate step from
    make_interactive_response. k must be used for exactly one response: two
    answers (z1, e1), (z2, e2) under one k reveal x_M = (z1-z2)/(e1-e2) mod q.
    """
    k = _random_exponent(q)
    return k, pow(g, k, p)


def make_interactive_response(x_M: int, k: int, challenge: int, q: int) -> int:
    """Third move of the interactive login: z = k + e*x_M mod q."""
    return (k + challenge * x_M) % q


def verify_interactive_login(R: int, z: int, e: int, X_M: int, p: int, q: int, g: int) -> bool:
    """TODO: check group element and g^z = R * X_M^e mod p."""
    raise NotImplementedError


def make_noninteractive_response(name: str, x_M: int, X_M: int, N: int,
                                 p: int, q: int, g: int) -> tuple[int, int]:
    """Non-interactive login proof for the server's nonce N: return (R, z).

    e = H("login", name, X_M, R, N), z = k + e*x_M mod q, with a fresh k.
    """
    k, R = make_interactive_commitment(p, q, g)
    e = H("login", name, X_M, R, N, q=q)
    return R, make_interactive_response(x_M, k, e, q)
