"""M2-18: with t accepted shares the server combines them and decrypts the vault."""
import hashlib
import unittest

from treasury.encoding import to_hex
from treasury.vault import new_vault

from tests.test_server_commitments import ACCEPTED
from tests.test_server_opening import NOT_OK, OK, OpeningTestCase

PLAINTEXT = b"club reserve code 4921\n"


class CombineTestCase(OpeningTestCase):
    def setup_treasury(self, t=3, n=5, plaintext=PLAINTEXT):
        self.upload_commitments(t, n)
        c1, c2, blob = new_vault(self.C[0], plaintext)
        message = self.vault(c1=to_hex(c1), c2=to_hex(c2), data=blob)
        self.assertEqual(self.founder_connection().ask(message), ACCEPTED)
        self.c1 = c1

    def open_with(self, members):
        self.peers = getattr(self, "peers", {})
        for i in members:
            if i not in self.peers:
                self.peers[i] = self.logged_in_member(f"M{i}")
        peers = {i: self.peers[i] for i in members}
        first = peers[members[0]]
        self.assertEqual(self.open(first), OK)
        for i, peer in peers.items():
            self.assertEqual(self.share(peer, self.answer_body(i)), OK)

    def opened_lines(self):
        return self.lines("vault opened")


class OpeningWithSharesTests(CombineTestCase):
    def test_three_members_open_the_vault_and_a_different_three_give_the_same_file(self):
        self.setup_treasury()
        digest = hashlib.sha256(PLAINTEXT).hexdigest()[:8]
        for members in ([1, 3, 5], [2, 4, 5]):
            self.open_with(members)
            line = self.opened_lines()[-1]
            self.assertIn(f"S={members}", line)
            self.assertIn(f"{len(PLAINTEXT)} bytes, sha256={digest}", line)
        self.assertEqual(len(self.opened_lines()), 2)

    def test_two_shares_do_not_open_it(self):
        self.setup_treasury()
        self.open_with([1, 3])
        self.assertEqual(self.opened_lines(), [])
        self.assertEqual(self.lines("did NOT open"), [])
        self.assertEqual(self.lines("fewer than t")[-1],
                         "opening: 2 of t=3 shares, fewer than t: the vault stays closed")

    def test_fewer_than_t_for_other_t(self):
        self.setup_treasury(4, 5)
        self.open_with([1, 2, 3])
        self.assertEqual(self.opened_lines(), [])
        self.assertEqual(self.lines("fewer than t")[-1],
                         "opening: 3 of t=4 shares, fewer than t: the vault stays closed")
        fourth = self.logged_in_member("M5")
        self.assertEqual(self.share(fourth, self.answer_body(5)), OK)
        self.assertEqual(len(self.opened_lines()), 1)

    def test_a_member_outside_1_to_n_is_refused(self):
        self.setup_treasury(2, 4)
        self.peers = {}
        peer = self.logged_in_member("M5")
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, self.answer_body(1)), NOT_OK)
        self.assertEqual(self.stored(), [])
        self.assertIn("member 5 is not one of the n=4 members", self.log_text())

    def test_a_fourth_share_does_not_open_it_again(self):
        self.setup_treasury()
        self.open_with([1, 2, 3, 4])
        self.assertEqual(len(self.opened_lines()), 1)

    def test_two_of_four(self):
        self.setup_treasury(2, 4)
        self.open_with([2, 4])
        self.assertIn("S=[2, 4]", self.opened_lines()[-1])

    def test_four_of_five(self):
        self.setup_treasury(4, 5)
        self.open_with([1, 2, 3, 5])
        self.assertIn("S=[1, 2, 3, 5]", self.opened_lines()[-1])

    def test_m_and_the_file_are_never_logged_in_full(self):
        self.setup_treasury()
        self.open_with([1, 3, 5])
        self.assertNotIn(PLAINTEXT.decode().strip(), self.log_text())
        self.assertNotIn(hashlib.sha256(PLAINTEXT).hexdigest(), self.log_text())


class WrongShareTests(CombineTestCase):
    def test_a_vault_that_does_not_match_the_shares_is_logged_as_not_opened(self):
        self.setup_treasury()
        # Replace the stored vault by one made for another key, as a broken setup would.
        c1, c2, blob = new_vault(self.C[1], PLAINTEXT)
        self.server.state.vault.update(c2=to_hex(c2), file=blob.hex())
        self.open_with([1, 3, 5])
        self.assertEqual(self.opened_lines(), [])
        self.assertEqual(len(self.lines("did NOT open")), 1)


if __name__ == "__main__":
    unittest.main()
