"""verify_request: signature, tampering and sequence numbers."""
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury.config import GROUP
from treasury.encoding import canonical_json
from treasury.requests import request_transcript, verify_request


def make_request(key, seq=1, op="spend", body=None, name="M1", group=GROUP):
    body = {"amount": 50} if body is None else body
    sig = key.sign(canonical_json(request_transcript(group, name, seq, op, body)),
                   ec.ECDSA(hashes.SHA256()))
    return {"op": op, "seq": seq, "body": body, "sig": sig.hex()}


class VerifyRequestTests(unittest.TestCase):
    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.public = self.key.public_key()

    def test_valid_request_accepted(self):
        self.assertTrue(verify_request(self.public, "M1", make_request(self.key), 0))

    def test_tampered_body_rejected(self):
        request = make_request(self.key)
        request["body"] = {"amount": 5000}
        self.assertFalse(verify_request(self.public, "M1", request, 0))

    def test_tampered_op_and_seq_rejected(self):
        for field, value in (("op", "pay"), ("seq", 9)):
            request = make_request(self.key)
            request[field] = value
            self.assertFalse(verify_request(self.public, "M1", request, 0), field)

    def test_signature_for_another_name_rejected(self):
        request = make_request(self.key, name="M2")
        self.assertFalse(verify_request(self.public, "M1", request, 0))
        self.assertTrue(verify_request(self.public, "M2", request, 0))

    def test_non_increasing_seq_rejected(self):
        request = make_request(self.key, seq=5)
        self.assertFalse(verify_request(self.public, "M1", request, 5))  # repeat
        self.assertFalse(verify_request(self.public, "M1", request, 7))  # older
        self.assertTrue(verify_request(self.public, "M1", request, 4))

    def test_wrong_key_rejected(self):
        other = ec.generate_private_key(ec.SECP256R1()).public_key()
        self.assertFalse(verify_request(other, "M1", make_request(self.key), 0))

    def test_signature_for_another_group_rejected(self):
        request = make_request(self.key, group="1-2")
        self.assertFalse(verify_request(self.public, "M1", request, 0))

    def test_extra_group_or_name_fields_rejected(self):
        for extra in ({"group": GROUP}, {"name": "M1"}, {"group": GROUP, "name": "M1"}):
            request = {**make_request(self.key), **extra}
            self.assertFalse(verify_request(self.public, "M1", request, 0), extra)

    def test_malformed_requests_return_false(self):
        good = make_request(self.key)
        bad = [
            None, "text", [], {}, {**good, "extra": 1},
            {**good, "sig": "zz"}, {**good, "sig": 5}, {**good, "sig": ""},
            {**good, "seq": "1"}, {**good, "seq": True}, {**good, "seq": 1.0},
            {**good, "body": "x"}, {**good, "op": 3},
            {k: v for k, v in good.items() if k != "sig"},
        ]
        for request in bad:
            self.assertFalse(verify_request(self.public, "M1", request, 0), request)


if __name__ == "__main__":
    unittest.main()
