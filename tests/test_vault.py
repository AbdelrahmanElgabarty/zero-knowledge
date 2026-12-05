import unittest

from cryptography.exceptions import InvalidTag

from treasury import vault
from treasury.config import g, p, q


class TestVault(unittest.TestCase):
    def setUp(self):
        self.s = 123456789 % q
        self.h = pow(g, self.s, p)

    def open_with_secret(self, c1, c2, blob):
        m = c2 * pow(pow(c1, self.s, p), -1, p) % p     # test only: uses s directly
        return vault.open_vault(m, blob)

    def test_roundtrip(self):
        c1, c2, blob = vault.new_vault(self.h, b"club treasure")
        self.assertEqual(self.open_with_secret(c1, c2, blob), b"club treasure")

    def test_wrong_m_fails(self):
        _, _, blob = vault.new_vault(self.h, b"x")
        with self.assertRaises(InvalidTag):
            vault.open_vault(4, blob)

    def test_tampered_blob_fails(self):
        c1, c2, blob = vault.new_vault(self.h, b"x")
        bad = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(InvalidTag):
            self.open_with_secret(c1, c2, bad)

    def test_every_vault_is_fresh(self):
        a, b = vault.new_vault(self.h, b"x"), vault.new_vault(self.h, b"x")
        self.assertNotEqual(a[0], b[0])
        self.assertNotEqual(a[2], b[2])

    def test_key_is_32_bytes_and_deterministic(self):
        self.assertEqual(len(vault.file_key(4)), 32)
        self.assertEqual(vault.file_key(4), vault.file_key(4))
        self.assertNotEqual(vault.file_key(4), vault.file_key(16))


if __name__ == "__main__":
    unittest.main()

