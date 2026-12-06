"""M2-36: other values of t and n work end to end (M2 Show live 4).

The real founder phase 2 (shares, signed commitments, vault, erase), the real
server and real members: with t and n other than 3 and 5, a set of t members
opens the vault and a set of t - 1 members does not. Runs in a temporary
folder, so the founder writes its runtime/Mi/share.json files there.
"""
import hashlib
import os
import tempfile
import unittest

from treasury import founder, member
from treasury.config import program_dir

from tests.test_member_send_share import SendShareTestCase
from tests.test_server import Log

PLAINTEXT = b"club treasury vault: other t and n\n"
DIGEST = hashlib.sha256(PLAINTEXT).hexdigest()[:8]


class OtherTAndNTests(SendShareTestCase):
    def setUp(self):
        super().setUp()
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        old = os.getcwd()
        os.chdir(folder.name)
        self.addCleanup(os.chdir, old)

    def founder_setup(self, t, n):
        """Founder phase 2, exactly as python -m treasury.founder --vault --t T --n N."""
        founder.run_vault_setup(self.founder, t, n, "127.0.0.1", self.server.port,
                                PLAINTEXT, Log())
        stored = self.server.state.commitments
        self.assertEqual((stored["t"], stored["n"], len(stored["C"])), (t, n, t))

    def own_share(self, i):
        return member.load_share(program_dir(f"M{i}") / founder.SHARE_FILE, f"M{i}")

    def open_with(self, members):
        """The first member asks for a new opening; every member sends its share."""
        self.assertTrue(self.client(f"M{members[0]}").request_opening())
        for i in members:
            self.assertTrue(self.client(f"M{i}").send_decryption_share(self.own_share(i)))
        self.assertEqual(self.stored(), sorted(members))

    def opened(self):
        return self.lines("vault opened")

    def assert_opened_by(self, members):
        line = self.opened()[-1]
        self.assertIn(f"opening with S={sorted(members)}:", line)
        self.assertIn(f"vault opened: {len(PLAINTEXT)} bytes, sha256={DIGEST}", line)

    def test_2_of_4(self):
        self.founder_setup(t=2, n=4)
        self.open_with([3])
        self.assertEqual(self.lines("opening with S="), [])   # not even tried
        self.assertEqual(self.lines("fewer than t")[-1],
                         "opening: 1 of t=2 shares, fewer than t: the vault stays closed")
        self.open_with([2, 4])
        self.assertEqual(len(self.opened()), 1)
        self.assert_opened_by([2, 4])

    def test_4_of_5(self):
        self.founder_setup(t=4, n=5)
        self.open_with([1, 2, 5])
        self.assertEqual(self.lines("opening with S="), [])   # not even tried
        self.assertEqual(self.lines("fewer than t")[-1],
                         "opening: 3 of t=4 shares, fewer than t: the vault stays closed")
        self.open_with([1, 3, 4, 5])
        self.assertEqual(len(self.opened()), 1)
        self.assert_opened_by([1, 3, 4, 5])

    def test_two_different_sets_of_t_give_the_same_file(self):
        self.founder_setup(t=3, n=6)
        self.open_with([1, 2, 6])
        self.open_with([3, 4, 5])
        self.assertEqual(len(self.opened()), 2)
        self.assert_opened_by([3, 4, 5])
        self.assertIn(f"sha256={DIGEST}", self.opened()[0])

    def test_the_founder_writes_one_share_per_member_and_no_more(self):
        self.founder_setup(t=2, n=4)
        for i in range(1, 5):
            self.assertEqual(self.own_share(i).index, i)
        self.assertFalse((program_dir("M5") / founder.SHARE_FILE).exists())


if __name__ == "__main__":
    unittest.main()
