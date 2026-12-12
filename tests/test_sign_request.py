"""sign_request: what the member sends must pass the server's verify_request."""
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury.config import GROUP
from treasury.encoding import canonical_json
from treasury.requests import REQUEST_FIELDS, request_transcript, sign_request, verify_request


class SignRequestTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.request = sign_request(self.key, GROUP, "M1", 1, "spend",
                                    {"amount": 50, "reason": "pizza"})

    def test_signed_request_verifies(self):
        self.assertTrue(verify_request(self.key.public_key(), "M1", self.request, 0))

    def test_exactly_the_fields_the_server_expects(self):
        self.assertEqual(set(self.request), REQUEST_FIELDS)
        self.assertEqual(set(self.request), {"op", "seq", "body", "sig"})
        self.assertEqual(
            {k: v for k, v in self.request.items() if k != "sig"},
            {"seq": 1, "op": "spend", "body": {"amount": 50, "reason": "pizza"}})

    def test_signature_is_lowercase_hex_over_the_transcript(self):
        sig = self.request["sig"]
        self.assertEqual(sig, sig.lower())
        transcript = request_transcript(GROUP, "M1", 1, "spend", {"amount": 50, "reason": "pizza"})
        self.key.public_key().verify(bytes.fromhex(sig), canonical_json(transcript),
                                     ec.ECDSA(hashes.SHA256()))

    def test_changes_after_signing_are_rejected(self):
        for field, value in (("body", {"amount": 5000, "reason": "pizza"}),
                             ("body", {"amount": 50, "reason": "pizza", "extra": 1}),
                             ("seq", 2), ("op", "pay")):
            with self.subTest(field=field, value=value):
                changed = dict(self.request, **{field: value})
                self.assertFalse(verify_request(self.key.public_key(), "M1", changed, 0))

    def test_the_server_must_name_the_signer(self):
        self.assertFalse(verify_request(self.key.public_key(), "M2", self.request, 0))

    def test_another_key_is_rejected(self):
        other = ec.generate_private_key(ec.SECP256R1())
        self.assertFalse(verify_request(other.public_key(), "M1", self.request, 0))

    def test_key_order_in_body_does_not_matter(self):
        reordered = dict(self.request, body={"reason": "pizza", "amount": 50})
        self.assertTrue(verify_request(self.key.public_key(), "M1", reordered, 0))

    def test_each_signature_is_fresh(self):
        again = sign_request(self.key, GROUP, "M1", 1, "spend", {"amount": 50, "reason": "pizza"})
        self.assertNotEqual(again["sig"], self.request["sig"])  # ECDSA uses a new nonce each time
        self.assertTrue(verify_request(self.key.public_key(), "M1", again, 0))


if __name__ == "__main__":
    unittest.main()
