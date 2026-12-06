"""Milestone 2, Nourine: decryption share + proof (M2-05).

Layout of a decryption share (all lowercase hex strings):  {"d", "T1", "T2", "z"}
Exponents are mod q, group elements mod p.
"""
import secrets

# >>> If the starter keeps these elsewhere, edit ONLY these two import lines. <<<
from treasury.config import g, p, q
from treasury.encoding import H, is_valid_element


def _hx(n: int) -> str:
    return format(n, "x")


def _unhex(s) -> int:
    if not isinstance(s, str) or not s or not set(s) <= set("0123456789abcdef"):
        raise ValueError("not lowercase hex")
    return int(s, 16)


# ==== M2-05 Decryption share with proof ====================================================
def make_dec_share(i: int, s_i: int, c1: int, h_i: int, d: int = None) -> dict:
    """Member i: d_i = c1^s_i, plus a proof that the SAME s_i is behind h_i = g^s_i and d_i.
    Proof: random w, T1 = g^w, T2 = c1^w, e = H("dec", i, c1, h_i, d_i, T1, T2), z = w + e*s_i mod q.
    `d` is only for attack A5: a cheater passes a wrong d (e.g. d_true*g); the proof then fails.
    Raises ValueError if c1 (received from the server) is not a group element: with c1 = p-1 (order 2)
    d would leak the parity of s_i."""
    if not is_valid_element(c1):          # Overview: accept u only if 1 < u < p and u^q mod p = 1
        raise ValueError("c1 is not a valid group element (need 1 < c1 < p and c1^q = 1 mod p)")
    if d is None:
        d = pow(c1, s_i, p)
    w = secrets.randbelow(q - 1) + 1
    T1, T2 = pow(g, w, p), pow(c1, w, p)
    e = H("dec", i, c1, h_i, d, T1, T2)
    z = (w + e * s_i) % q
    return {"d": _hx(d), "T1": _hx(T1), "T2": _hx(T2), "z": _hx(z)}

# ==== M2-06 Verify a decryption share ======================================================
def verify_dec_share(i: int, c1: int, h_i: int, sh: dict):
    """Server side. Returns (ok, e). ok only if  g^z = T1 * h_i^e  AND  c1^z = T2 * d^e  (mod p)."""
    try:
        d, T1, T2, z = (_unhex(sh[k]) for k in ("d", "T1", "T2", "z"))
    except (KeyError, ValueError, TypeError):
        return False, None
    if not all(is_valid_element(x) for x in (d, T1, T2)) or not 0 <= z < q:
        return False, None
    e = H("dec", i, c1, h_i, d, T1, T2)
    ok1 = pow(g, z, p) == T1 * pow(h_i, e, p) % p
    ok2 = pow(c1, z, p) == T2 * pow(d, e, p) % p
    return ok1 and ok2, e

# ==== M2-07 Combine shares =================================================================
def combine(c2: int, ds: dict, S) -> int:
    """ds maps member index -> d_i (int). D = product of d_i^lambda_i mod p; m = c2 * D^(-1) mod p."""
    from treasury.sharing import lagrange_coefficient   # M2-04
    S = sorted(S)
    D = 1
    for i in S:
        D = D * pow(ds[i], lagrange_coefficient(i, S, q), p) % p
    return c2 * pow(D, -1, p) % p
 