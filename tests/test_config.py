import pytest

from treasury import config


def _is_probable_prime(n: int) -> bool:
    """Miller-Rabin with a fixed set of bases (plenty to catch a typo)."""
    small = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    if n < 2:
        return False
    for s in small:
        if n % s == 0:
            return n == s
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in small:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _floor_pi_times_2_pow(bits: int) -> int:
    """floor(pi * 2**bits) using Machin: pi = 16*atan(1/5) - 4*atan(1/239)."""
    guard = 64
    one = 1 << (bits + guard)

    def atan_inverse(x: int) -> int:
        x2 = x * x
        term = one // x
        total = term
        sign, k = -1, 1
        while term:
            term //= x2
            total += sign * (term // (2 * k + 1))
            sign, k = -sign, k + 1
        return total

    pi_scaled = 4 * (4 * atan_inverse(5) - atan_inverse(239))
    return pi_scaled >> guard


def test_group_is_valid():
    config.validate_group()  # raises if unsorted / malformed


def test_group_rejects_unsorted(monkeypatch):
    monkeypatch.setattr(config, "GROUP", "16007284-16006612")
    with pytest.raises(RuntimeError):
        config.validate_group()


def test_p_matches_rfc3526_group14_formula():
    expected = (2**2048 - 2**1984 - 1
                + 2**64 * (_floor_pi_times_2_pow(1918) + 124476))
    assert config.P == expected


def test_p_and_q_are_prime_and_g_has_order_q():
    assert config.P.bit_length() == 2048
    assert config.Q == (config.P - 1) // 2
    assert _is_probable_prime(config.P)
    assert _is_probable_prime(config.Q)
    assert config.G == 4
    assert pow(config.G, config.Q, config.P) == 1


def test_member_names_follow_n():
    assert config.member_names(4) == ["M1", "M2", "M3", "M4"]