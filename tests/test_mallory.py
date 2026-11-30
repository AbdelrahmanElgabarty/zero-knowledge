"""
tests/test_mallory.py

Unit tests for treasury/mallory.py's A1 attack.

Run with:  python -m unittest discover -s tests

These tests mock out sockets and SecureChannel so they run instantly with
no real server/member processes. The actual cryptographic claim ("the
server rejects a tampered-but-not-resigned request", "M1 rejects an
unsigned step-2 in secure mode") can only truly be proven by running the
real programs -- that's what your live demo + screen recording are for.
These tests cover the parts of mallory.py's OWN logic that are worth
pinning down: the relay loop, and the tamper-without-resigning behaviour.
"""

import json
import unittest
from unittest.mock import MagicMock, patch

from treasury import mallory


class FakeChannel:
    """Stand-in for treasury.channel.SecureChannel: identity 'encryption'
    (returns the bytes unchanged) so we can assert on exactly what the
    relay loop decided to forward, without real AES-GCM in the way."""

    def __init__(self):
        self.encrypted_calls = []

    def decrypt(self, frame: bytes) -> bytes:
        return frame

    def encrypt(self, plaintext: bytes) -> bytes:
        self.encrypted_calls.append(plaintext)
        return plaintext


class TestRelayForwardsUnchangedByDefault(unittest.TestCase):
    """Without --tamper-field, Mallory must forward every message
    byte-for-byte -- this is the baseline "transparent proxy" behaviour
    the whole MITM depends on."""

    def test_forwards_plaintext_request_unchanged(self):
        message = {"op": "spend", "seq": 1,
                   "body": {"amount": 50, "reason": "pizza"}, "sig": "deadbeef"}
        raw = json.dumps(message).encode("utf-8")

        src_channel = FakeChannel()
        dst_channel = FakeChannel()
        stop_event = __import__("threading").Event()

        with patch.object(mallory, "recv_bytes", side_effect=[raw, None]), \
             patch.object(mallory, "send_bytes") as mock_send_bytes:
            mallory.relay(MagicMock(), src_channel, MagicMock(), dst_channel,
                           "M1 -> Mallory -> server", stop_event,
                           tamper_field=None, tamper_value=None)

        self.assertEqual(len(dst_channel.encrypted_calls), 1)
        forwarded = json.loads(dst_channel.encrypted_calls[0].decode("utf-8"))
        self.assertEqual(forwarded, message)


class TestTamperWithoutResigning(unittest.TestCase):
    """When --tamper-field is set, the relay mutates request.body but does
    NOT touch "sig" -- proving the signature now covers a transcript that
    doesn't match the signed one, which is exactly what should make the
    real server's signature check fail."""

    def test_tampers_body_field_but_leaves_signature_untouched(self):
        original_sig = "deadbeef"
        message = {"op": "spend", "seq": 1,
                   "body": {"amount": 50, "reason": "pizza"}, "sig": original_sig}
        raw = json.dumps(message).encode("utf-8")

        src_channel = FakeChannel()
        dst_channel = FakeChannel()
        stop_event = __import__("threading").Event()

        with patch.object(mallory, "recv_bytes", side_effect=[raw, None]), \
             patch.object(mallory, "send_bytes"):
            mallory.relay(MagicMock(), src_channel, MagicMock(), dst_channel,
                           "M1 -> Mallory -> server", stop_event,
                           tamper_field="amount", tamper_value=5000)

        forwarded = json.loads(dst_channel.encrypted_calls[0].decode("utf-8"))
        self.assertEqual(forwarded["body"]["amount"], 5000)
        # The signature must be byte-for-byte the original -- Mallory has
        # no way to produce a new one, and that's the whole point.
        self.assertEqual(forwarded["sig"], original_sig)

    def test_does_not_tamper_non_request_messages(self):
        message = {"op": "login-result", "ok": True}
        raw = json.dumps(message).encode("utf-8")

        src_channel = FakeChannel()
        dst_channel = FakeChannel()
        stop_event = __import__("threading").Event()

        with patch.object(mallory, "recv_bytes", side_effect=[raw, None]), \
             patch.object(mallory, "send_bytes"):
            mallory.relay(MagicMock(), src_channel, MagicMock(), dst_channel,
                           "server -> Mallory -> M1", stop_event,
                           tamper_field="amount", tamper_value=5000)

        forwarded = json.loads(dst_channel.encrypted_calls[0].decode("utf-8"))
        self.assertEqual(forwarded, message)


class TestRequestFrameDetection(unittest.TestCase):
    def test_request_frame_is_the_four_fields_with_a_non_control_op(self):
        frame = {"op": "spend", "seq": 1, "body": {}, "sig": "ab"}
        self.assertTrue(mallory.is_request_frame(frame))
        self.assertFalse(mallory.is_request_frame({**frame, "op": "register"}))
        self.assertFalse(mallory.is_request_frame({"op": "spend", "seq": 1, "body": {}}))
        self.assertFalse(mallory.is_request_frame({"op": "login-result", "ok": True}))
        self.assertFalse(mallory.is_request_frame(None))


class TestRelayStopsOnChannelError(unittest.TestCase):
    """A bad nonce counter or a failed AES-GCM tag must stop the relay --
    Mallory cannot (and should not try to) recover from that; it mirrors
    the real replay-protection the project requires."""

    def test_stops_relay_on_channel_error(self):
        from treasury.channel import ChannelError

        class ExplodingChannel(FakeChannel):
            def decrypt(self, frame):
                raise ChannelError("bad nonce counter")

        stop_event = __import__("threading").Event()
        with patch.object(mallory, "recv_bytes", return_value=b"irrelevant"), \
             patch.object(mallory, "send_bytes") as mock_send_bytes:
            mallory.relay(MagicMock(), ExplodingChannel(), MagicMock(), FakeChannel(),
                           "M1 -> Mallory -> server", stop_event, None, None)

        self.assertTrue(stop_event.is_set())
        mock_send_bytes.assert_not_called()


if __name__ == "__main__":
    unittest.main()
