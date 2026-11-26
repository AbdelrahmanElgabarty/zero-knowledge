import json
from datetime import date

import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates as certs


@pytest.fixture
def founder_key():
    return certs.generate_private_key()


@pytest.fixture
def member_pem():
    return certs.public_key_to_pem(certs.generate_private_key().public_key())


def make(founder_key, member_pem, name="M1", expires="2026-12-31"):
    return certs.create_certificate(founder_key, name, member_pem, expires).to_dict()


def test_valid_certificate_accepted(founder_key, member_pem):
    cert = make(founder_key, member_pem)
    ok, reason = certs.check_certificate(cert, founder_key.public_key(), "M1",
                                         today=date(2026, 11, 26))
    assert ok, reason


def test_certificate_signed_by_someone_else_rejected(founder_key, member_pem):
    mallory_key = certs.generate_private_key()
    forged = make(mallory_key, member_pem)
    assert not certs.verify_certificate(forged, founder_key.public_key(), "M1")


def test_expired_certificate_rejected(founder_key, member_pem):
    cert = make(founder_key, member_pem, expires="2020-01-01")
    ok, reason = certs.check_certificate(cert, founder_key.public_key(), "M1")
    assert not ok and "EXPIRED" in reason


def test_expiry_day_itself_is_still_valid(founder_key, member_pem):
    cert = make(founder_key, member_pem, expires="2026-12-31")
    pub = founder_key.public_key()
    assert certs.verify_certificate(cert, pub, "M1", today=date(2026, 12, 31))
    assert not certs.verify_certificate(cert, pub, "M1", today=date(2027, 1, 1))


def test_wrong_name_rejected(founder_key, member_pem):
    cert = make(founder_key, member_pem, name="M1")
    ok, reason = certs.check_certificate(cert, founder_key.public_key(), "M2")
    assert not ok and "name" in reason


def test_wrong_group_rejected_even_with_valid_signature(founder_key, member_pem, monkeypatch):
    monkeypatch.setattr(certs, "GROUP", "1-2-3")
    other_group_cert = make(founder_key, member_pem)   # properly signed, wrong group
    monkeypatch.undo()
    ok, reason = certs.check_certificate(other_group_cert, founder_key.public_key(), "M1")
    assert not ok and "group" in reason


@pytest.mark.parametrize("field,value", [
    ("name", "M3"), ("expires", "2099-01-01"), ("group", "1-2-3"),
])
def test_tampered_field_breaks_signature(founder_key, member_pem, field, value):
    cert = make(founder_key, member_pem)
    cert[field] = value
    assert not certs.verify_certificate(cert, founder_key.public_key(), cert["name"])


def test_tampered_public_key_rejected(founder_key, member_pem):
    cert = make(founder_key, member_pem)
    cert["public_key"] = certs.public_key_to_pem(certs.generate_private_key().public_key())
    assert not certs.verify_certificate(cert, founder_key.public_key(), "M1")


def test_missing_or_extra_fields_rejected(founder_key, member_pem):
    pub = founder_key.public_key()
    cert = make(founder_key, member_pem)
    no_sig = {k: v for k, v in cert.items() if k != "sig"}
    extra = dict(cert, admin="yes")
    assert not certs.verify_certificate(no_sig, pub, "M1")
    assert not certs.verify_certificate(extra, pub, "M1")
    assert not certs.verify_certificate("not a dict", pub, "M1")


def test_garbage_signature_does_not_crash(founder_key, member_pem):
    pub = founder_key.public_key()
    cert = make(founder_key, member_pem)
    for bad in ("", "zz", "00" * 70):
        assert not certs.verify_certificate(dict(cert, sig=bad), pub, "M1")


def test_non_p256_key_rejected(founder_key):
    pem = certs.public_key_to_pem(ec.generate_private_key(ec.SECP384R1()).public_key())
    cert = make(founder_key, pem)
    ok, reason = certs.check_certificate(cert, founder_key.public_key(), "M1")
    assert not ok and "P-256" in reason


def test_json_round_trip(founder_key, member_pem):
    cert = json.loads(json.dumps(make(founder_key, member_pem), indent=2))
    assert certs.verify_certificate(cert, founder_key.public_key(), "M1")