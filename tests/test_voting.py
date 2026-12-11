"""Milestone 3: the server opens votes and accepts one signed ballot per member."""
import logging
import unittest
from types import SimpleNamespace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury.config import GROUP, G, P
from treasury.encoding import canonical_json
from treasury.requests import sign_request
from treasury.server import Server
from treasury.voting import ballot_transcript


class BallotTest(unittest.TestCase):
    def setUp(self):
        log = logging.getLogger("test_voting")
        log.disabled = True
        self.server = Server(None, log, port=0)
        self.addCleanup(self.server.close)
        self.server.state.commitments = {"n": 5}
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.session = SimpleNamespace(name="M1", public_key=self.key.public_key())
        self.server.open_vote(self.session, {"op": "spend"})
        self.number = self.server.state.vote.number

    def body(self, c1=None, number=None, name="M1", key=None):
        c1 = format(pow(G, 7, P), "x") if c1 is None else c1
        c2 = format(pow(G, 9, P), "x")
        number = self.number if number is None else number
        transcript = ballot_transcript(GROUP, name, number, c1, c2)
        signature = (key or self.key).sign(canonical_json(transcript), ec.ECDSA(hashes.SHA256()))
        return {"vote": number, "c1": c1, "c2": c2, "ballot_sig": signature.hex()}

    def accept(self, body):
        request = {"op": "ballot", "seq": 1, "body": body, "sig": ""}
        return self.server.collect_ballot(self.session, request) is None   # None: accepted

    def test_good_ballot_is_stored(self):
        self.assertTrue(self.accept(self.body()))
        self.assertEqual(list(self.server.state.vote.ballots), ["M1"])

    def test_altered_spending_request_opens_no_vote(self):
        self.session.logged_in = True
        request = sign_request(self.key, GROUP, "M1", 1, "spend", {"amount": 50, "reason": "x"})
        request["body"] = {"amount": 5000, "reason": "x"}
        self.assertFalse(self.server.on_request(self.session, request)["ok"])
        self.assertEqual(self.server.state.vote.number, self.number)

    def test_second_ballot_is_refused(self):
        self.assertTrue(self.accept(self.body()))
        self.assertFalse(self.accept(self.body()))

    def test_one_changed_value_fails_the_signature(self):
        body = self.body()
        body["c2"] = format(pow(G, 10, P), "x")
        self.assertFalse(self.accept(body))

    def test_another_members_ballot_is_refused(self):
        self.assertFalse(self.accept(self.body(name="M2")))
        self.assertFalse(self.accept(self.body(key=ec.generate_private_key(ec.SECP256R1()))))

    def test_wrong_vote_number_is_refused(self):
        self.assertFalse(self.accept(self.body(number=self.number + 1)))

    def test_a_new_spending_request_leaves_the_earlier_vote_open(self):
        self.server.open_vote(self.session, {"op": "spend"})
        self.assertNotEqual(self.server.state.vote.number, self.number)
        self.assertTrue(self.accept(self.body()))
        self.assertEqual(list(self.server.state.votes[self.number].ballots), ["M1"])
        self.assertEqual(self.server.state.vote.ballots, {})

    def test_bad_group_elements_and_fields_are_refused(self):
        for bad in ("1", format(P, "x"), format(P - 1, "x"), "0a", "ZZ"):
            self.assertFalse(self.accept(self.body(c1=bad)), bad[:8])
        for body in ({}, {**self.body(), "extra": 1}, {**self.body(), "vote": True},
                     {**self.body(), "ballot_sig": 5}):
            self.assertFalse(self.accept(body))
        self.assertEqual(self.server.state.vote.ballots, {})

    def test_no_commitments_or_unknown_member_is_refused(self):
        self.server.state.commitments = {"n": 0}
        self.assertFalse(self.accept(self.body()))
        self.server.state.commitments = None
        self.assertFalse(self.accept(self.body()))


if __name__ == "__main__":
    unittest.main()
