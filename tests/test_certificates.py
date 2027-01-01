import json
import unittest
from datetime import date
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates as certs
from treasury.config import DEFAULT_CERT_EXPIRES


class CertificateTests(unittest.TestCase):
    def setUp(self):
        self.founder_key = certs.generate_private_key()
        self.founder_pub = self.founder_key.public_key()
        self.member_pem = certs.public_key_to_pem(
            certs.generate_private_key().public_key())

    def make(self, signer=None, name="M1", expires=DEFAULT_CERT_EXPIRES, pem=None):
        return certs.create_certificate(
            signer or self.founder_key, name, pem or self.member_pem, expires).to_dict()

    def test_valid_certificate_accepted(self):
        ok, reason = certs.check_certificate(
            self.make(), self.founder_pub, "M1", today=date(2026, 11, 26))
        self.assertTrue(ok, reason)

    def test_certificate_signed_by_someone_else_rejected(self):
        forged = self.make(signer=certs.generate_private_key())
        self.assertFalse(certs.verify_certificate(forged, self.founder_pub, "M1"))

    def test_expired_certificate_rejected(self):
        ok, reason = certs.check_certificate(
            self.make(expires="2020-01-01"), self.founder_pub, "M1")
        self.assertFalse(ok)
        self.assertIn("EXPIRED", reason)

    def test_expiry_day_itself_is_still_valid(self):
        cert = self.make(expires="2026-12-31")
        self.assertTrue(certs.verify_certificate(
            cert, self.founder_pub, "M1", today=date(2026, 12, 31)))
        self.assertFalse(certs.verify_certificate(
            cert, self.founder_pub, "M1", today=date(2027, 1, 1)))

    def test_wrong_name_rejected(self):
        ok, reason = certs.check_certificate(
            self.make(name="M1"), self.founder_pub, "M2")
        self.assertFalse(ok)
        self.assertIn("name", reason)

    def test_wrong_group_rejected_even_with_valid_signature(self):
        with mock.patch.object(certs, "GROUP", "1-2-3"):
            other_group_cert = self.make()        # properly signed, wrong group
        ok, reason = certs.check_certificate(other_group_cert, self.founder_pub, "M1")
        self.assertFalse(ok)
        self.assertIn("group", reason)

    def test_tampered_field_breaks_signature(self):
        for field, value in [("name", "M3"), ("expires", "2099-01-01"), ("group", "1-2-3")]:
            with self.subTest(field=field):
                cert = self.make()
                cert[field] = value
                self.assertFalse(
                    certs.verify_certificate(cert, self.founder_pub, cert["name"]))

    def test_tampered_public_key_rejected(self):
        cert = self.make()
        cert["public_key"] = certs.public_key_to_pem(
            certs.generate_private_key().public_key())
        self.assertFalse(certs.verify_certificate(cert, self.founder_pub, "M1"))

    def test_missing_or_extra_fields_rejected(self):
        cert = self.make()
        no_sig = {k: v for k, v in cert.items() if k != "sig"}
        extra = dict(cert, admin="yes")
        self.assertFalse(certs.verify_certificate(no_sig, self.founder_pub, "M1"))
        self.assertFalse(certs.verify_certificate(extra, self.founder_pub, "M1"))
        self.assertFalse(certs.verify_certificate("not a dict", self.founder_pub, "M1"))

    def test_garbage_signature_does_not_crash(self):
        cert = self.make()
        for bad in ("", "zz", "00" * 70):
            with self.subTest(sig=bad):
                self.assertFalse(
                    certs.verify_certificate(dict(cert, sig=bad), self.founder_pub, "M1"))

    def test_non_p256_key_rejected(self):
        pem = certs.public_key_to_pem(ec.generate_private_key(ec.SECP384R1()).public_key())
        ok, reason = certs.check_certificate(self.make(pem=pem), self.founder_pub, "M1")
        self.assertFalse(ok)
        self.assertIn("P-256", reason)

    def test_json_round_trip(self):
        cert = json.loads(json.dumps(self.make(), indent=2))
        self.assertTrue(certs.verify_certificate(cert, self.founder_pub, "M1"))


if __name__ == "__main__":
    unittest.main()