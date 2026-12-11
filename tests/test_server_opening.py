"""M2-16: a member asks to open the vault and the server collects decryption shares."""
import secrets
import tempfile
import unittest
from pathlib import Path

from treasury import certificates, member
from treasury.config import G, GROUP, P, Q
from treasury.encoding import H, short_sig, to_hex
from treasury.requests import sign_request
from treasury.server import DecryptionShare
from treasury.sharing import make_commitments, make_shares, verification_key

from tests.test_server import Log
from tests.test_server_commitments import ACCEPTED
from tests.test_server_vault import VaultTestCase

OK = {"op": "request-result", "ok": True}
NOT_OK = {"op": "request-result", "ok": False}
# An element of order 2: in range, but u^q mod p != 1.
NOT_AN_ELEMENT = to_hex(P - 1)


class OpeningTestCase(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.seqs = {}

    def upload_commitments(self, t=3, n=5):
        coefficients, self.shares = make_shares(secrets.randbelow(Q), t, n, Q)
        self.C = make_commitments(coefficients)
        message = self.upload(C=[to_hex(c) for c in self.C], t=t, n=n)
        self.assertEqual(self.founder_connection().ask(message), ACCEPTED)

    def upload_vault(self):
        message = self.vault()
        self.assertEqual(self.founder_connection().ask(message), ACCEPTED)
        self.c1 = int(message["c1"], 16)

    def setup_treasury(self, t=3, n=5):
        self.upload_commitments(t, n)
        self.upload_vault()

    def answer_body(self, i):
        """The body member i sends, made as the handout says."""
        s_i = self.shares[i - 1]
        w = secrets.randbelow(Q)
        d, T1, T2 = pow(self.c1, s_i, P), pow(G, w, P), pow(self.c1, w, P)
        e = H("dec", i, self.c1, verification_key(i, self.C, P, Q), d, T1, T2)
        return {"d": to_hex(d), "T1": to_hex(T1), "T2": to_hex(T2), "z": to_hex((w + e * s_i) % Q)}

    def signed(self, peer, op, body, seq=None, key=None):
        name = peer.identity.name
        if seq is None:
            seq = self.seqs[peer] = self.seqs.get(peer, 0) + 1
        return sign_request(key or peer.identity.private_key, GROUP, name, seq, op, body)

    def open(self, peer, body=None):
        return peer.ask(self.signed(peer, "open", {} if body is None else body))

    def share(self, peer, body):
        reply = peer.ask(self.signed(peer, "decryption-share", body))
        reply.pop("reason", None)   # why it was refused; tested in test_handout_gaps
        return reply

    def lines(self, text):
        return [line for line in self.log.lines if text in line]

    def open_lines(self):
        return self.lines(": open received from ")

    def share_lines(self):
        return self.lines("decryption share from ")

    def stored(self):
        opening = self.server.state.current_opening()
        return None if opening is None else sorted(opening.shares)


class CollectingTests(OpeningTestCase):
    def test_request_and_three_answers_are_collected_under_one_opening(self):
        self.setup_treasury()
        peers = {i: self.logged_in_member(f"M{i}") for i in (1, 3, 5)}
        request = self.signed(peers[1], "open", {})
        self.assertEqual(peers[1].ask(request), OK)
        self.assertEqual(self.stored(), [])   # the requester's share is not added by itself
        bodies = {i: self.answer_body(i) for i in peers}
        for i, peer in peers.items():
            self.assertEqual(self.share(peer, bodies[i]), OK, i)
        opening = self.server.state.current_opening()
        self.assertEqual(opening.requester, "M1")
        self.assertEqual(opening.request, request)
        self.assertEqual(opening.shares, {
            i: DecryptionShare(i, **{key: int(value, 16) for key, value in bodies[i].items()})
            for i in peers})
        self.assertEqual([(r["name"], r["op"]) for r in self.server.state.ledger],
                         [("M1", "open"), ("M1", "decryption-share"),
                          ("M3", "decryption-share"), ("M5", "decryption-share")])
        c1 = self.server.state.vault["c1"][:8]
        self.assertEqual(self.open_lines(), [
            f"M1: open received from M1: c1={c1} -> ACCEPTED, new opening with no shares"])
        expected = []
        for count, i in enumerate((1, 3, 5), 1):
            shown = " ".join(f"{key}={bodies[i][key][:8]}" for key in ("d", "T1", "T2", "z"))
            expected.append(f"M{i}: decryption share from M{i}: {shown} -> proof OK, stored, "
                            f"shares collected: {count}, t=3; g^z = T1*h_i^e and c1^z = T2*d^e: OK")
        self.assertEqual(self.share_lines(), expected)
        for body in bodies.values():
            for value in body.values():
                self.assertNotIn(value[:90], self.log_text())

    def test_second_open_discards_the_first(self):
        self.setup_treasury()
        peers = {i: self.logged_in_member(f"M{i}") for i in range(1, 6)}
        self.assertEqual(self.open(peers[1]), OK)
        for i in (1, 3, 5):
            self.assertEqual(self.share(peers[i], self.answer_body(i)), OK)
        self.assertEqual(self.stored(), [1, 3, 5])
        before = self.server.state.current_opening()
        self.assertEqual(self.open(peers[2]), OK)
        self.assertEqual(self.server.state.current_opening().requester, "M2")
        self.assertEqual(self.stored(), [])
        self.assertIn("M2: open received from M2: ", self.open_lines()[-1])
        self.assertIn("earlier opening asked by M1 discarded with 3 shares", self.open_lines()[-1])
        for i in (2, 4, 5):
            self.assertEqual(self.share(peers[i], self.answer_body(i)), OK)
        self.assertEqual(self.stored(), [2, 4, 5])
        self.assertEqual(sorted(before.shares), [1, 3, 5])   # a copy: it does not change

    def test_open_ignores_the_body(self):
        self.setup_treasury()
        peer = self.logged_in_member("M2")
        self.assertEqual(self.open(peer, {"name": "M3", "anything": 1}), OK)
        self.assertEqual(self.server.state.current_opening().requester, "M2")

    def test_other_t_and_n_and_member_index_from_the_session(self):
        for name, i, t, n in (("M4", 4, 2, 4), ("M7", 7, 5, 9), ("M12", 12, 1, 12)):
            self.server.state.commitments = self.server.state.vault = None
            self.setup_treasury(t, n)
            peer = self.logged_in_member(name)
            self.assertEqual(self.open(peer), OK, name)
            self.assertEqual(self.share(peer, self.answer_body(i)), OK, name)
            self.assertEqual(self.stored(), [i])
            self.assertTrue(self.share_lines()[-1].endswith(f"shares collected: 1, t={t}; g^z = T1*h_i^e and c1^z = T2*d^e: OK"))

    def test_z_zero_is_in_range_but_its_proof_fails(self):
        self.setup_treasury()
        peer = self.logged_in_member()
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, {**self.answer_body(1), "z": "0"}), NOT_OK)
        self.assertEqual(self.stored(), [])
        self.assertIn("proof FAILED, rejected", self.share_lines()[-1])

    def test_largest_z_passes_the_range_check_but_its_proof_fails(self):
        self.setup_treasury()
        peer = self.logged_in_member()
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, {**self.answer_body(1), "z": to_hex(Q - 1)}), NOT_OK)
        self.assertIn("proof FAILED, rejected", self.share_lines()[-1])

    def test_real_member_client_can_send_both(self):
        self.setup_treasury()
        with tempfile.TemporaryDirectory() as directory:
            store = member.MemberStore(Path(directory), "M1")
            client = member.MemberClient(self.identity(), store, "127.0.0.1",
                                         self.server.port, Log())
            with client:
                self.assertTrue(client.register())
                self.assertTrue(client.login_interactive())
                self.assertTrue(client.send_request("open", {}))
                self.assertTrue(client.send_request("decryption-share", self.answer_body(1)))
                self.assertFalse(client.send_request("decryption-share", self.answer_body(1)))
                self.assertTrue(client.send_request("spend", {"amount": 1}))
        self.assertEqual(self.stored(), [1])


class RefusedOpenTests(OpeningTestCase):
    def assert_refused_open(self, peer, reason):
        self.assertEqual(self.open(peer), NOT_OK)
        self.assertIsNone(self.server.state.current_opening())
        self.assertTrue(self.open_lines()[-1].endswith("-> REFUSED: " + reason),
                        self.open_lines()[-1])
        self.assertEqual(self.server.state.ledger[-1]["op"], "open")   # accepted, then refused

    def test_nothing_stored(self):
        peer = self.logged_in_member()
        self.assert_refused_open(peer, "no vault is stored")
        self.assertIn("c1=(none)", self.open_lines()[-1])

    def test_commitments_but_no_vault(self):
        self.upload_commitments()
        self.assert_refused_open(self.logged_in_member(), "no vault is stored")

    def test_vault_but_no_commitments_then_both(self):
        self.upload_vault()
        peer = self.logged_in_member()
        self.assert_refused_open(peer, "no commitments are stored")
        self.upload_commitments()
        self.assertEqual(self.open(peer), OK)   # the session is still usable


class RefusedShareTests(OpeningTestCase):
    def opened(self, name="M1"):
        self.setup_treasury()
        peer = self.logged_in_member(name)
        self.assertEqual(self.open(peer), OK)
        return peer

    def assert_refused_share(self, peer, body, reason):
        before = self.server.state.current_opening()
        count = len(self.server.state.ledger)
        self.assertEqual(self.share(peer, body), NOT_OK, reason)
        self.assertEqual(self.server.state.current_opening(), before)
        self.assertEqual(len(self.server.state.ledger), count)   # a refused share is not added
        line = self.share_lines()[-1]
        self.assertIn("-> REFUSED: ", line)
        self.assertIn(reason, line)
        self.assertNotIn("\n", line)
        self.assertLess(len(line), 300)

    def test_no_opening_is_active(self):
        self.setup_treasury()
        peer = self.logged_in_member()
        self.assert_refused_share(peer, self.answer_body(1), "no opening is active")
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, self.answer_body(1)), OK)

    def test_missing_or_other_keys(self):
        peer = self.opened()
        good = self.answer_body(1)
        reason = "the body must have exactly the keys d, T1, T2, z"
        for key in good:
            self.assert_refused_share(peer, {k: v for k, v in good.items() if k != key}, reason)
            self.assertIn(f"{key}=(missing)", self.share_lines()[-1])
        for body in ({}, {**good, "e": "1"}, {**good, "i": "2"}, {**good, "x\n" * 500: "1"}):
            self.assert_refused_share(peer, body, reason)
        self.assertEqual(self.share(peer, good), OK)

    def test_values_that_are_not_canonical_hex(self):
        peer = self.opened()
        good = self.answer_body(1)
        bad = ("", "0x4", "04", "00", "A", " 4", "4\n", "-4", "g", 4, None, True, ["4"], {},
               "f" * 513, "\nM9: fake line " * 100)
        for key in good:
            for value in bad:
                self.assert_refused_share(peer, {**good, key: value},
                                          f"{key} is not lowercase hex without leading zeros")
        self.assertEqual(self.share(peer, good), OK)

    def test_values_that_are_not_group_elements(self):
        peer = self.opened()
        good = self.answer_body(1)
        for key in ("d", "T1", "T2"):
            for value in ("0", "1", NOT_AN_ELEMENT, to_hex(P), to_hex(P + 4)):
                self.assert_refused_share(peer, {**good, key: value},
                                          f"{key} is not a group element")
        self.assertEqual(self.share(peer, good), OK)

    def test_z_not_below_q(self):
        peer = self.opened()
        good = self.answer_body(1)
        for z in (Q, Q + 1, P):
            self.assert_refused_share(peer, {**good, "z": to_hex(z)}, "z is not below q")
        self.assertEqual(self.share(peer, good), OK)

    def test_second_share_is_refused_and_the_first_is_kept(self):
        peer = self.opened()
        self.assertEqual(self.share(peer, self.answer_body(1)), OK)
        first = self.server.state.current_opening().shares[1]
        self.assert_refused_share(peer, self.answer_body(1), "already has a share")
        self.assertEqual(self.server.state.current_opening().shares, {1: first})
        # The same member on a new connection is still the same member.
        again = self.connect(self.identity("M1"))
        x_M = secrets.randbelow(Q - 1) + 1
        self.server.state.registered["M1"] = pow(G, x_M, P)
        self.assertTrue(again.login_interactive(x_M))
        self.seqs[again] = self.seqs[peer]
        self.assert_refused_share(again, self.answer_body(1), "already has a share")


class RejectedByTheRequestPathTests(OpeningTestCase):
    def assert_rejected(self, peer, request, reason):
        ledger = list(self.server.state.ledger)
        before = self.server.state.current_opening()
        del self.log.lines[:]
        self.assertEqual(peer.ask(request), NOT_OK)
        self.assertEqual(self.server.state.ledger, ledger)
        self.assertEqual(self.server.state.current_opening(), before)
        self.assertEqual(self.open_lines() + self.share_lines(), [])
        self.assertIn(reason, self.log_text())

    def requests(self, peer, **kwargs):
        yield self.signed(peer, "open", {}, **kwargs)
        yield self.signed(peer, "decryption-share", self.answer_body(1), **kwargs)

    def test_not_logged_in(self):
        self.setup_treasury()
        peer = self.connect(self.identity())
        for request in self.requests(peer):
            self.assert_rejected(peer, request, "REJECTED: not logged in")

    def test_bad_signature(self):
        self.setup_treasury()
        peer = self.logged_in_member()
        self.assertEqual(self.open(peer), OK)
        for request in self.requests(peer, key=certificates.generate_private_key()):
            self.assert_rejected(peer, request, "REJECTED (signature check failed")
        self.assertEqual(self.share(peer, self.answer_body(1)), OK)

    def test_replayed_seq(self):
        self.setup_treasury()
        peer = self.logged_in_member()
        opening = self.signed(peer, "open", {})
        self.assertEqual(peer.ask(opening), OK)
        answer = self.signed(peer, "decryption-share", self.answer_body(1))
        self.assertEqual(peer.ask(answer), OK)
        for request in (opening, answer):
            self.assert_rejected(peer, request, "REJECTED (seq check failed")
        self.assertEqual(self.stored(), [1])   # the replayed open discarded nothing
        self.assertEqual(self.open(peer), OK)
        self.assertIn(short_sig(self.server.state.ledger[-1]["sig"]), self.log_text())


class ProofCheckTests(OpeningTestCase):
    def test_three_good_shares_and_one_bad_give_three_accepted_and_a_logged_rejection(self):
        self.setup_treasury()
        peers = {i: self.logged_in_member(f"M{i}") for i in (1, 2, 3, 4)}
        self.assertEqual(self.open(peers[1]), OK)
        bad = self.answer_body(3)
        bad["d"] = to_hex(int(bad["d"], 16) * G % P)
        self.assertEqual(self.share(peers[1], self.answer_body(1)), OK)
        self.assertEqual(self.share(peers[3], bad), NOT_OK)
        self.assertEqual(self.share(peers[2], self.answer_body(2)), OK)
        self.assertEqual(self.share(peers[4], self.answer_body(4)), OK)
        self.assertEqual(self.stored(), [1, 2, 4])
        rejected = [line for line in self.share_lines() if "proof FAILED" in line]
        self.assertEqual(len(rejected), 1)
        self.assertEqual(rejected[0], f"decryption share from M3: d={bad['d'][:8]} proof FAILED, rejected; g^z = T1*h_i^e and c1^z = T2*d^e: FAILED")

    def test_a_rejected_member_may_send_a_good_share_afterwards(self):
        self.setup_treasury()
        peer = self.logged_in_member("M2")
        self.assertEqual(self.open(peer), OK)
        bad = {**self.answer_body(2), "T1": to_hex(G)}
        self.assertEqual(self.share(peer, bad), NOT_OK)
        self.assertEqual(self.stored(), [])
        self.assertEqual(self.share(peer, self.answer_body(2)), OK)
        self.assertEqual(self.stored(), [2])

    def test_a_good_proof_of_another_member_is_rejected(self):
        self.setup_treasury()
        peer = self.logged_in_member("M1")
        self.assertEqual(self.open(peer), OK)
        self.assertEqual(self.share(peer, self.answer_body(2)), NOT_OK)
        self.assertEqual(self.stored(), [])


if __name__ == "__main__":
    unittest.main()
