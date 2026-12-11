"""M2-25: attack A5 against the secure server. The server rejects M3's changed d_3 by its
proof and opens the vault with another member. The code under test is the proof check
(M2-17) and the combine step (M2-18)."""
import hashlib
import unittest

from treasury.config import G, P
from treasury.encoding import short

from tests.test_member_cheat import CheatTestCase
from tests.test_server_combine import PLAINTEXT


class RejectM3Tests(CheatTestCase):
    def test_m3_is_rejected_and_another_member_opens_the_original_file(self):
        self.setup_treasury()
        self.start_opening("M1")
        self.assertTrue(self.send(1))
        self.assertTrue(self.send(2))
        self.assertFalse(self.send(3, cheat=True))
        wrong = self.true_d(3) * G % P
        self.assertEqual(self.lines("proof FAILED"),
                         [f"decryption share from M3: d={short(wrong)} proof FAILED, rejected; g^z = T1*h_i^e and c1^z = T2*d^e: FAILED"])
        self.assertEqual(self.stored(), [1, 2])          # M3 is not in the set
        self.assertEqual(self.lines("vault opened"), [])

        self.assertTrue(self.send(4))                    # another member takes M3's place
        [opened] = self.lines("vault opened")
        self.assertIn("opening with S=[1, 2, 4]:", opened)
        digest = hashlib.sha256(PLAINTEXT).hexdigest()[:8]
        self.assertIn(f"vault opened: {len(PLAINTEXT)} bytes, sha256={digest}", opened)


if __name__ == "__main__":
    unittest.main()
