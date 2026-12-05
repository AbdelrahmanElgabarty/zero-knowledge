"""M2-15: the server receives a member's signed complaint and logs it."""
import secrets
import tempfile
import unittest
from pathlib import Path

from treasury import certificates, member
from treasury.config import G, GROUP, P, Q
from treasury.encoding import short, short_sig, to_hex
from treasury.requests import sign_request
from treasury.sharing import make_commitments, make_shares

from tests.test_server import Log
from tests.test_server_commitments import ACCEPTED, CommitmentTestCase

OK = {"op": "request-result", "ok": True}
NOT_OK = {"op": "request-result", "ok": False}


class ComplaintTestCase(CommitmentTestCase):
    def upload_shared_secret(self, t=3, n=5):
        """Upload real commitments and return the shares [s_1, ..., s_n]."""
        coefficients, shares = make_shares(secrets.randbelow(Q), t, n, Q)
        C = [to_hex(c) for c in make_commitments(coefficients)]
        self.assertEqual(self.founder_connection().ask(self.upload(C=C, t=t, n=n)), ACCEPTED)
        return shares

    def complaint(self, peer, seq=1, body=None, key=None):
        return sign_request(key or peer.identity.private_key, GROUP, peer.identity.name,
                            seq, "complaint", {} if body is None else body)

    def complaint_lines(self):
        return [line for line in self.log.lines if "received a complaint" in line]

    def expected_line(self, i, share, request):
        # h_i = g^(s_i) for an honest founder: computed here without the commitments.
        return (f"M{i}: received a complaint from member M{i}: M{i} reports that its share "
                "check failed: "
                f"h_{i}={short(pow(G, share, P))} sig={short_sig(request['sig'])}")


class AcceptedComplaintTests(ComplaintTestCase):
    def test_complaint_is_accepted_recorded_and_logged(self):
        shares = self.upload_shared_secret()
        peer = self.logged_in_member()
        request = self.complaint(peer)
        self.assertEqual(peer.ask(request), OK)
        self.assertEqual(self.server.state.ledger, [{"group": GROUP, "name": "M1", **request}])
        self.assertEqual(self.complaint_lines(), [self.expected_line(1, shares[0], request)])
        self.assertIn("M1: request seq=1 op='complaint'", self.log_text())

    def test_complaint_before_any_commitments(self):
        peer = self.logged_in_member()
        request = self.complaint(peer)
        self.assertEqual(peer.ask(request), OK)
        self.assertEqual(len(self.server.state.ledger), 1)
        self.assertEqual(self.complaint_lines(), [
            "M1: received a complaint from member M1: M1 reports that its share check failed: "
            f"h_1 is unknown because no commitments are stored sig={short_sig(request['sig'])}"])

    def test_other_member_and_other_t_and_n(self):
        for name, i, t, n in (("M4", 4, 2, 4), ("M7", 7, 5, 9), ("M12", 12, 1, 12)):
            self.server.state.commitments = None
            del self.log.lines[:]
            shares = self.upload_shared_secret(t, n)
            peer = self.logged_in_member(name)
            request = self.complaint(peer)
            self.assertEqual(peer.ask(request), OK, name)
            self.assertEqual(self.complaint_lines(),
                             [self.expected_line(i, shares[i - 1], request)], name)

    def test_body_does_not_choose_the_member(self):
        shares = self.upload_shared_secret()
        peer = self.logged_in_member("M2")
        request = self.complaint(peer, body={"name": "M3", "i": 3})
        self.assertEqual(peer.ask(request), OK)
        self.assertEqual(self.complaint_lines(), [self.expected_line(2, shares[1], request)])

    def test_session_keeps_working_and_server_changes_nothing_else(self):
        self.upload_shared_secret()
        peer = self.logged_in_member()
        commitments = dict(self.server.state.commitments)
        registered = dict(self.server.state.registered)
        self.assertEqual(peer.ask(self.complaint(peer, 1)), OK)
        self.assertEqual(self.server.state.commitments, commitments)
        self.assertEqual(self.server.state.registered, registered)
        self.assertEqual(self.server.state.last_seq, {"M1": 1})
        self.assertEqual(peer.ask(peer.request(2)), OK)
        self.assertEqual(self.fetch(peer, 3)["op"], "commitments")
        self.assertEqual(peer.ask(self.complaint(peer, 4)), OK)
        self.assertEqual([r["op"] for r in self.server.state.ledger],
                         ["complaint", "spend", "get-commitments", "complaint"])
        self.assertEqual(len(self.complaint_lines()), 2)

    def test_real_member_client_can_send_it(self):
        with tempfile.TemporaryDirectory() as directory:
            store = member.MemberStore(Path(directory), "M1")
            client = member.MemberClient(self.identity(), store, "127.0.0.1",
                                         self.server.port, Log())
            with client:
                self.assertTrue(client.register())
                self.assertTrue(client.login_interactive())
                self.assertTrue(client.send_request("complaint", {}))
        self.assertEqual([r["op"] for r in self.server.state.ledger], ["complaint"])
        self.assertEqual(len(self.complaint_lines()), 1)


class RejectedComplaintTests(ComplaintTestCase):
    def assert_rejected(self, peer, request, reason):
        ledger = list(self.server.state.ledger)
        del self.log.lines[:]
        self.assertEqual(peer.ask(request), NOT_OK)
        self.assertEqual(self.server.state.ledger, ledger)
        self.assertEqual(self.complaint_lines(), [])
        self.assertIn(reason, self.log_text())

    def test_bad_signature(self):
        self.upload_shared_secret()
        peer = self.logged_in_member()
        forged = self.complaint(peer, key=certificates.generate_private_key())
        self.assert_rejected(peer, forged, "REJECTED (signature or seq check failed)")

    def test_replayed_seq(self):
        self.upload_shared_secret()
        peer = self.logged_in_member()
        request = self.complaint(peer)
        self.assertEqual(peer.ask(request), OK)
        self.assert_rejected(peer, request, "REJECTED (signature or seq check failed)")

    def test_not_logged_in(self):
        self.upload_shared_secret()
        peer = self.connect(self.identity())
        self.assert_rejected(peer, self.complaint(peer), "REJECTED: not logged in")


if __name__ == "__main__":
    unittest.main()
