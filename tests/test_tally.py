"""M3-3: tally, decryption and result (M3 steps 3 to 5).

Runs against the real server with real member clients: a spending request opens
a vote, every member sends an encrypted ballot (M3-2), the server multiplies the
ballots into C_1 and C_2, t members send d_i = C_1^(s_i) with a proof exactly as
when they open the vault (M2), and the server finds T and logs passed/rejected.
"""
from unittest import mock

from treasury import member, server
from treasury.config import G, P, Q
from treasury.decryption import make_dec_share
from treasury.encoding import to_hex

from tests.test_member_send_share import SendShareTestCase


class TallyTestCase(SendShareTestCase):
    def vote(self, yes, t=3, n=5):
        """Open a vote and let all n members vote; the members in `yes` vote yes."""
        self.setup_treasury(t=t, n=n)
        self.assertTrue(self.client("M1").send_request("spend", {"amount": 50,
                                                                  "reason": "pizza"}))
        self.number = self.server.state.vote.number
        for i in range(1, n + 1):
            self.assertTrue(self.client(f"M{i}").cast_ballot(self.number,
                                                             "yes" if i in yes else "no"))

    def tally(self, members):
        for i in members:
            self.assertTrue(self.client(f"M{i}").send_tally_share(self.member_share(i)))

    def product(self, k):
        out = 1
        for c in self.server.state.vote.ballots.values():
            out = out * c[k] % P
        return out

    def results(self):
        return self.lines("yes votes of n=")

    def raw_share(self, i, d=None, **change):
        """A tally-share body made by hand for member i (optionally with a wrong d)."""
        C1 = self.server.state.vote.tally[0]
        c = self.client(f"M{i}")
        c.check_share(self.member_share(i))
        body = {"vote": self.number, **make_dec_share(i, self.shares[i - 1], C1, c.h_i, d)}
        body.update(change)
        return c, body


class ResultTests(TallyTestCase):
    def test_T_for_0_2_3_and_5_yes_votes(self):
        for yes, verdict in (((), "REJECTED"), ((2, 4), "REJECTED"),
                             ((1, 3, 5), "PASSED"), ((1, 2, 3, 4, 5), "PASSED")):
            with self.subTest(yes=yes):
                self.setUp()
                self.vote(yes)
                self.tally([1, 2, 3])
                [line] = self.results()
                self.assertIn(f"T={len(yes)} yes votes of n=5 -> {verdict} (passes if T >= 3)",
                              line)
                self.assertIn(f"vote {self.number}: tally with S=[1, 2, 3]: g^T=", line)

    def test_2_fails_and_3_passes(self):
        self.vote((1, 5))
        self.tally([2, 4, 5])
        self.assertIn("T=2 yes votes of n=5 -> REJECTED", self.results()[0])
        self.setUp()
        self.vote((1, 2, 5))
        self.tally([2, 4, 5])
        self.assertIn("T=3 yes votes of n=5 -> PASSED", self.results()[0])

    def test_any_t_members_give_the_same_T(self):
        self.vote((2, 3, 4))
        self.tally([1, 4, 5])
        self.assertIn("T=3", self.results()[0])
        self.tally([2, 3])                       # more shares: stored, no second result
        self.assertEqual(len(self.results()), 1)


class TallyStartTests(TallyTestCase):
    def test_the_tally_is_the_product_of_all_n_ballots(self):
        self.vote((1, 2))
        C1, C2 = self.server.state.vote.tally
        self.assertEqual((C1, C2), (self.product(0), self.product(1)))
        [line] = self.lines("ballots are in -> tally")
        self.assertIn(f"vote {self.number}: all n=5 ballots are in -> tally C1="
                      f"{to_hex(C1)[:8]} C2={to_hex(C2)[:8]}", line)
        number, got_C1, got_C2 = self.client("M3").get_tally()
        self.assertEqual((number, got_C1, got_C2), (self.number, C1, C2))

    def test_no_tally_before_all_n_have_voted(self):
        self.setup_treasury()
        self.assertTrue(self.client("M1").send_request("spend", {"amount": 5, "reason": "x"}))
        number = self.server.state.vote.number
        for i in (1, 2, 3, 4):
            self.client(f"M{i}").cast_ballot(number, "yes")
        self.assertIsNone(self.server.state.vote.tally)
        self.assertEqual(self.lines("ballots are in"), [])
        with self.assertRaises(member.MemberError):
            self.client("M2").get_tally()
        self.assertIn("vote " + str(number) + " has 4 ballots, not all n yet",
                      self.lines("get-tally -> nothing sent")[-1])

    def test_no_single_ballot_is_ever_decrypted(self):
        self.vote((1, 3))
        with mock.patch.object(server, "combine", wraps=server.combine) as spy:
            self.tally([1, 2, 3])
        [call] = spy.call_args_list
        self.assertEqual(call.args[0], self.product(1))   # only C_2, the product
        self.assertNotIn(call.args[0], [c2 for _, c2 in self.server.state.vote.ballots.values()])


class ProofTests(TallyTestCase):
    def test_a_bad_proof_is_rejected_and_another_member_takes_part(self):
        self.vote((1, 2, 3))
        self.tally([1, 2])
        good = pow(self.server.state.vote.tally[0], self.shares[2], P)
        c, body = self.raw_share(3, d=good * G % P)
        self.assertFalse(c._signed_request("tally-share", body, "request-result").get("ok"))
        self.assertEqual(len(self.lines("proof FAILED, rejected")), 1)
        self.assertEqual(self.results(), [])
        self.tally([4])
        self.assertIn("tally with S=[1, 2, 4]", self.results()[0])
        self.assertIn("T=3", self.results()[0])

    def test_fewer_than_t_shares_give_no_result(self):
        self.vote((1, 2, 3, 4))
        self.tally([1, 2])
        self.assertEqual(self.results(), [])
        self.assertEqual(self.lines("tally shares, fewer than t")[-1],
                         f"vote {self.number}: 2 of t=3 tally shares, fewer than t: "
                         "no result yet")

    def test_a_member_whose_share_check_failed_refuses(self):
        self.vote((1,))
        c = self.client("M4")
        self.assertFalse(c.send_tally_share(member.Share(4, (self.shares[3] + 1) % Q)))
        self.assertTrue(c.store.refuses_openings)
        self.assertFalse(c.send_tally_share(self.member_share(4)))
        self.assertIn("tally share M4: not sent: M4 refuses", self.text("M4"))
        sent = [e for e in self.server.state.ledger if e["op"] == "tally-share"]
        self.assertEqual(sent, [])

    def test_malformed_or_late_shares_are_refused(self):
        self.vote((1,))
        c, good = self.raw_share(2)
        for body, why in (({k: v for k, v in good.items() if k != "vote"}, "exactly the keys"),
                          ({**good, "e": "1"}, "exactly the keys"),
                          ({**good, "vote": self.number + 1}, "this vote is not open"),
                          ({**good, "vote": str(self.number)}, "exactly the keys"),
                          ({**good, "d": "04"}, "not lowercase hex"),
                          ({**good, "d": "1"}, "d is not a group element"),
                          ({**good, "z": to_hex(Q)}, "z is not below q")):
            self.assertFalse(c._signed_request("tally-share", body, "request-result")["ok"])
            self.assertIn(why, self.lines("tally share from M2")[-1])
        self.assertTrue(c._signed_request("tally-share", good, "request-result")["ok"])
        self.assertFalse(c._signed_request("tally-share", good, "request-result")["ok"])
        self.assertIn("already sent a share", self.lines("tally share from M2")[-1])

    def test_a_new_spending_request_drops_the_old_tally(self):
        self.vote((1, 2, 3))
        c, body = self.raw_share(1)
        self.assertTrue(self.client("M2").send_request("spend", {"amount": 9, "reason": "y"}))
        self.assertFalse(c._signed_request("tally-share", body, "request-result")["ok"])
        self.assertIn("this vote is not open", self.lines("tally share from M1")[-1])


class OtherTAndNTests(TallyTestCase):
    def test_2_of_4(self):
        self.vote((1, 2, 4), t=2, n=4)
        self.tally([3, 4])
        self.assertIn("tally with S=[3, 4]", self.results()[0])
        self.assertIn("T=3 yes votes of n=4 -> PASSED", self.results()[0])

    def test_4_of_6(self):
        self.vote((5, 6), t=4, n=6)
        self.tally([1, 2, 3])
        self.assertEqual(self.results(), [])
        self.tally([6])
        self.assertIn("T=2 yes votes of n=6 -> REJECTED", self.results()[0])
