"""Standalone tests for treasury.channel.SecureChannel and the handshake's
key-derivation helpers. No dependency on certificates/login/requests — this
is the part of M1 that doesn't need C's RFC3526 group.
"""
import unittest

from cryptography.hazmat.primitives.asymmetric import ec

from treasury import channel


def _ecdh_both_sides():
    """Simulate both sides of the handshake and return matching channels."""
    member_priv = channel.generate_p256_keypair()
    server_priv = channel.generate_p256_keypair()
    X = channel.public_key_to_hex(member_priv.public_key())
    Y = channel.public_key_to_hex(server_priv.public_key())

    member_shared = member_priv.exchange(ec.ECDH(), channel.public_key_from_hex(Y))
    server_shared = server_priv.exchange(ec.ECDH(), channel.public_key_from_hex(X))
    assert member_shared == server_shared

    m2s, s2m = channel.derive_directional_keys(member_shared, "M1", X, Y)
    member_channel = channel.SecureChannel(send_key=m2s, receive_key=s2m)
    server_channel = channel.SecureChannel(send_key=s2m, receive_key=m2s)
    return member_channel, server_channel


class ChannelTests(unittest.TestCase):
    def test_ecdh_and_derived_keys_match_on_both_sides(self):
        member_priv = channel.generate_p256_keypair()
        server_priv = channel.generate_p256_keypair()
        X = channel.public_key_to_hex(member_priv.public_key())
        Y = channel.public_key_to_hex(server_priv.public_key())

        member_shared = member_priv.exchange(ec.ECDH(), channel.public_key_from_hex(Y))
        server_shared = server_priv.exchange(ec.ECDH(), channel.public_key_from_hex(X))
        self.assertEqual(member_shared, server_shared)

        keys_a = channel.derive_directional_keys(member_shared, "M1", X, Y)
        keys_b = channel.derive_directional_keys(server_shared, "M1", X, Y)
        self.assertEqual(keys_a, keys_b)

    def test_encrypt_decrypt_round_trip(self):
        member_channel, server_channel = _ecdh_both_sides()
        frame = member_channel.encrypt(b"hello server")
        self.assertEqual(server_channel.decrypt(frame), b"hello server")

    def test_replayed_frame_is_rejected(self):
        member_channel, server_channel = _ecdh_both_sides()
        frame = member_channel.encrypt(b"hello server")
        server_channel.decrypt(frame)
        with self.assertRaises(channel.ChannelError):
            server_channel.decrypt(frame)

    def test_tampered_frame_is_rejected(self):
        member_channel, server_channel = _ecdh_both_sides()
        frame = member_channel.encrypt(b"hello server")
        tampered = frame[:-1] + bytes([frame[-1] ^ 1])
        with self.assertRaises(channel.ChannelError):
            server_channel.decrypt(tampered)

    def test_out_of_order_counter_is_rejected(self):
        member_channel, server_channel = _ecdh_both_sides()
        member_channel.encrypt(b"first")  # advances send_counter to 1
        skipped = member_channel.encrypt(b"second")
        with self.assertRaises(channel.ChannelError):
            server_channel.decrypt(skipped)  # expects counter 0, got 1



class PointEncodingTests(unittest.TestCase):
    def test_only_uncompressed_points_are_accepted(self):
        key = channel.generate_p256_keypair().public_key()
        uncompressed = channel.public_key_to_hex(key)
        self.assertEqual(len(uncompressed), 130)
        channel.public_key_from_hex(uncompressed)  # fine
        compressed = key.public_bytes(
            channel.serialization.Encoding.X962,
            channel.serialization.PublicFormat.CompressedPoint).hex()
        for bad in (compressed, uncompressed[2:], "", None, 5):
            with self.assertRaises((ValueError, TypeError)):
                channel.public_key_from_hex(bad)

if __name__ == "__main__":
    unittest.main()
