"""Milestone 2 Shamir sharing and public commitments."""
import secrets

from .config import G, P, Q


def evaluate_polynomial(coefficients: list[int], x: int, q: int) -> int:
    """Evaluate f(x) = a_0 + a_1*x + ... + a_(t-1)*x^(t-1) mod q using Horner's method."""
    if not coefficients:
        raise ValueError("coefficients must not be empty")
    if q <= 0:
        raise ValueError("q must be positive")
    result = 0
    for coeff in reversed(coefficients):
        result = (result * x + coeff) % q
    return result


def make_shares(secret: int, t: int, n: int, q: int) -> tuple[list[int], list[int]]:
    """Build a random degree-(t-1) polynomial with f(0) = secret mod q.

    Returns (coefficients, shares) where:
      - coefficients = [s, a_1, ..., a_(t-1)] with a_k drawn via secrets in 0..q-1
      - shares = [f(1), f(2), ..., f(n)] mod q (member Mi gets shares[i - 1])
    """
    if not (1 <= t <= n):
        raise ValueError(f"require 1 <= t <= n, got t={t}, n={n}")
    if q <= 1:
        raise ValueError("q must be > 1")
    if not (0 <= secret < q):
        raise ValueError("secret must be in 0..q-1")
    coefficients = [secret] + [secrets.randbelow(q) for _ in range(t - 1)]
    shares = [evaluate_polynomial(coefficients, i, q) for i in range(1, n + 1)]
    return coefficients, shares


def make_commitments(coefficients: list[int], p: int = P, g: int = G) -> list[int]:
    """Compute public commitments C_k = g^(a_k) mod p (C_0 = g^s mod p)."""
    if not coefficients:
        raise ValueError("coefficients must not be empty")
    return [pow(g, a_k, p) for a_k in coefficients]


def vault_public_key(commitments: list[int]) -> int:
    """Return the vault's public key h = C_0."""
    if not commitments:
        raise ValueError("commitments must not be empty")
    return commitments[0]


def verification_key(member_index: int, commitments: list[int],
                     p: int = P, q: int | None = None) -> int:
    """Compute member i's verification key h_i = prod_{k=0}^{t-1} C_k^(i^k) mod p."""
    if isinstance(member_index, bool) or not isinstance(member_index, int) or member_index <= 0:
        raise ValueError("member_index must be a positive integer")
    if not commitments:
        raise ValueError("commitments must not be empty")
    h_i = 1
    for k, c_k in enumerate(commitments):
        exponent = pow(member_index, k, q) if q is not None else member_index ** k
        h_i = (h_i * pow(c_k, exponent, p)) % p
    return h_i


def verify_share(share: int, member_index: int, commitments: list[int],
                 p: int, q: int, g: int) -> bool:
    """Check g^share == h_i = C_0 * C_1^i * ... * C_(t-1)^(i^(t-1)) mod p.

    Returns True only if share is an int in 0..q-1, member_index >= 1, every
    commitment is a valid order-q group element (1 < C_k < p and C_k^q mod p == 1),
    and g^share mod p == h_i. Never raises on a bad share.
    """
    if isinstance(share, bool) or not isinstance(share, int):
        return False
    if isinstance(member_index, bool) or not isinstance(member_index, int) or member_index <= 0:
        return False
    if not (0 <= share < q) or not commitments:
        return False
    for c_k in commitments:
        if isinstance(c_k, bool) or not isinstance(c_k, int):
            return False
        if not (1 < c_k < p and pow(c_k, q, p) == 1):
            return False
    h_i = verification_key(member_index, commitments, p, q)
    return pow(g, share, p) == h_i


def lagrange_coefficient(i: int, selected_indices: list[int], q: int) -> int:
    """Coefficient at zero for selected member i:
    lambda_i = product over j in selected_indices, j != i, of j * (j - i)^(-1) mod q."""
    if q <= 1:
        raise ValueError("q must be > 1")
    if not selected_indices:
        raise ValueError("selected_indices must not be empty")
    for idx in selected_indices:
        if isinstance(idx, bool) or not isinstance(idx, int) or idx <= 0:
            raise ValueError("member indices must be positive integers")
    if len(set(selected_indices)) != len(selected_indices):
        raise ValueError("selected_indices must not contain duplicates")
    if i not in selected_indices:
        raise ValueError("i must be one of the selected indices")
    numerator = 1
    denominator = 1
    for j in selected_indices:
        if j == i:
            continue
        numerator = numerator * j % q
        denominator = denominator * (j - i) % q
    return numerator * pow(denominator, -1, q) % q
 