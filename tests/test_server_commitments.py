"""M2-13: the founder uploads signed commitments, logged-in members fetch them."""
import secrets
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates, framing, member
from treasury.config import G, GROUP, P, Q
from treasury.encoding import canonical_json, short_sig, to_hex
from treasury.login import register_login_secret
from treasury.requests import sign_request
from treasury.sharing import make_commitments, make_shares

from tests.test_server import ServerTestCase, issue

REFUSED = {"op": "upload-result", "ok": False}
ACCEPTED = {"op": "upload-result", "ok": True}
NOTHING = {"op": "commitments", "ok": False}


def new_commitments(t=3, n=5):
    coefficients, _ = make_shares(secrets.randbelow(Q), t, n, Q)
    return [to_hex(c) for c in make_commitments(coefficients)]


class CommitmentTestCase(ServerTestCase):
    def fetch(self, peer, seq=1):
        """Send get-commitments as the signed request it is."""
        return peer.ask(sign_request(peer.identity.private_key, GROUP, peer.identity.name,
                                     seq, "get-commitments", {}))

    def founder_identity(self, signer=None, certified=None):
        """A certificate named founder. By default it is the real one: issued by
        the founder to itself."""
        signer = signer or self.founder
        certified = certified or signer
        pem = certificates.public_key_to_pem(certified.public_key())
        cert = certificates.create_certificate(signer, "founder", pem, "2099-12-31").to_dict()
        return member.Identity("founder", certified, cert, self.founder.public_key())

    def upload(self, C=None, t=3, n=5, key=None, group=GROUP):
        C = new_commitments(t, n) if C is None else C
        sig = (key or self.founder).sign(canonical_json(["commitments", group, t, n, C]),
                                         ec.ECDSA(hashes.SHA256())).hex()
        return {"op": "upload-commitments", "t": t, "n": n, "C": C, "sig": sig}

    def logged_in_member(self, name="M1"):
        peer = self.connect(self.identity(name))
        x_M, X_M = register_login_secret(name, P, Q, G)
        self.assertTrue(peer.register(X_M))
        self.assertTrue(peer.login_interactive(x_M))
        return peer


class UploadAndServeTests(CommitmentTestCase):
    def test_good_upload_is_stored_and_served(self):
        message = self.upload()
        self.assertEqual(self.connect(self.founder_identity()).ask(message), ACCEPTED)
        reply = self.fetch(self.logged_in_member())
        self.assertEqual(reply, {"op": "commitments", "t": 3, "n": 5,
                                 "C": message["C"], "sig": message["sig"]})
        # A member can verify the founder's signature itself.
        self.founder.public_key().verify(
            bytes.fromhex(reply["sig"]),
            canonical_json(["commitments", GROUP, reply["t"], reply["n"], reply["C"]]),
            ec.ECDSA(hashes.SHA256()))
        shown = ", ".join(c[:8] for c in message["C"])
        self.assertIn(f"founder: upload-commitments received: t=3 n=5 C=[{shown}] "
                      f"sig={short_sig(message['sig'])}", self.log_text())
        self.assertIn(f"M1: get-commitments received -> sent t=3 n=5 C=[{shown}]", self.log_text())

    def test_login_noninteractive_also_allows_get_commitments(self):
        self.connect(self.founder_identity()).ask(self.upload())
        peer = self.connect(self.identity())
        x_M, X_M = register_login_secret("M1", P, Q, G)
        peer.register(X_M)
        self.assertTrue(peer.ask(peer.nonce_proof("M1", x_M, X_M))["ok"])
        self.assertEqual(self.fetch(peer)["t"], 3)

    def test_other_thresholds(self):
        for t, n in ((1, 1), (2, 4), (4, 5), (5, 5), (3, 5000)):
            self.server.state.commitments = None
            founder = self.connect(self.founder_identity())
            self.assertEqual(founder.ask(self.upload(t=t, n=n)), ACCEPTED, (t, n))
            self.assertEqual(len(self.server.state.commitments["C"]), t)

    def test_get_before_any_upload(self):
        self.assertEqual(self.fetch(self.logged_in_member()), NOTHING)
        self.assertIn("nothing uploaded yet", self.log_text())

    def test_get_without_login_is_refused(self):
        self.connect(self.founder_identity()).ask(self.upload())
        peer = self.connect(self.identity())
        self.assertEqual(self.fetch(peer), NOTHING)
        peer.register(register_login_secret("M1", P, Q, G)[1])  # registered is not logged in
        self.assertEqual(self.fetch(peer, 2), NOTHING)
        self.assertIn("not logged in", self.log_text())
        self.assertEqual(self.server.state.ledger, [])

    def test_get_commitments_must_be_a_signed_request(self):
        self.connect(self.founder_identity()).ask(self.upload())
        peer = self.logged_in_member()
        self.assertEqual(peer.ask({"op": "get-commitments"}), NOTHING)  # unsigned
        forged = sign_request(certificates.generate_private_key(), GROUP, "M1", 1,
                              "get-commitments", {})
        self.assertEqual(peer.ask(forged), NOTHING)
        self.assertEqual(self.server.state.ledger, [])
        self.assertEqual(self.fetch(peer, 1)["t"], 3)
        self.assertEqual(self.fetch(peer, 1), NOTHING)  # replayed seq
        self.assertEqual([r["op"] for r in self.server.state.ledger], ["get-commitments"])

    def test_second_upload_with_different_values_is_rejected(self):
        founder = self.connect(self.founder_identity())
        first = self.upload()
        self.assertEqual(founder.ask(first), ACCEPTED)
        for second in (self.upload(), self.upload(C=first["C"], n=6),
                       self.upload(t=2)):
            self.assertEqual(founder.ask(second), REFUSED)
        other = self.connect(self.founder_identity())  # also from a new connection
        self.assertEqual(other.ask(self.upload()), REFUSED)
        self.assertEqual(self.server.state.commitments["C"], first["C"])
        self.assertIn("different commitments are already stored", self.log_text())

    def test_identical_upload_again_changes_nothing(self):
        founder = self.connect(self.founder_identity())
        first = self.upload()
        again = self.upload(C=first["C"])  # same values, new ECDSA signature
        self.assertEqual(founder.ask(first), ACCEPTED)
        self.assertEqual(founder.ask(again), ACCEPTED)
        self.assertEqual(self.server.state.commitments["sig"], first["sig"])
        self.assertIn("same values already stored", self.log_text())


class BadUploadTests(CommitmentTestCase):
    def setUp(self):
        super().setUp()
        self.peer = self.connect(self.founder_identity())

    def assert_refused(self, message, reason):
        del self.log.lines[:]
        self.assertEqual(self.peer.ask(message), REFUSED, reason)
        self.assertIsNone(self.server.state.commitments)
        self.assertIn(reason, self.log_text())

    def test_changed_commitment_is_rejected(self):
        message = self.upload()
        message["C"][1] = to_hex(int(message["C"][1], 16) * G % P)  # still a group element
        self.assert_refused(message, "founder signature INVALID")

    def test_changed_t_or_n_is_rejected(self):
        message = self.upload()
        message["n"] = 6
        self.assert_refused(message, "founder signature INVALID")

    def test_wrong_signer_is_rejected(self):
        self.assert_refused(self.upload(key=certificates.generate_private_key()),
                            "founder signature INVALID")

    def test_signature_for_another_group_is_rejected(self):
        self.assert_refused(self.upload(group="1-2-3"), "founder signature INVALID")

    def test_signature_must_be_lowercase_hex(self):
        for change in (str.upper, lambda sig: sig[:2] + " " + sig[2:], lambda sig: "zz",
                       lambda sig: None, lambda sig: 5):
            message = self.upload()
            message["sig"] = change(message["sig"])
            self.assert_refused(message, "founder signature INVALID")

    def test_signed_invalid_element_is_rejected(self):
        # 0, 1, p-1 (order 2) and p are not in the subgroup of order q.
        for bad in (0, 1, P - 1, P, P + 4):
            C = new_commitments()
            C[2] = to_hex(bad)
            self.assert_refused(self.upload(C=C), "is not a group element")

    def test_commitment_spelling(self):
        good = new_commitments()
        upper = to_hex(P - 2).upper()  # certainly has letters
        for bad in (upper, "0x" + good[0], "0" + good[0], " " + good[0], "", "xyz",
                    "f" * 100_000, 4, None, ["4"]):
            self.assert_refused(self.upload(C=[bad, *good[1:]]), "is not lowercase hex")

    def test_bad_t_and_n(self):
        C = new_commitments()
        for t, n in ((0, 5), (-1, 5), (6, 5), (3, 2),
                     (True, 5), (3, True), ("3", 5), (3.0, 5),
                     (3, 5.0), (None, 5), (3, None), ([3], 5)):
            message = self.upload(C=C)
            message.update(t=t, n=n)
            self.assert_refused(message, "need integers 1 <= t <= n")

    def test_wrong_number_of_commitments(self):
        for C in (new_commitments()[:2], new_commitments() + ["4"], [], "444", {"0": "4"}, None, 3):
            message = self.upload()
            message["C"] = C
            self.assert_refused(message, "C must be a list of t values")

    def test_missing_fields_and_connection_stays_usable(self):
        for field in ("t", "n", "C", "sig"):
            message = self.upload()
            del message[field]
            self.assertEqual(self.peer.ask(message), REFUSED, field)
        self.assertEqual(self.peer.ask({"op": "upload-commitments"}), REFUSED)
        self.assertEqual(self.peer.ask(self.upload()), ACCEPTED)

    def test_number_too_long_for_json_closes_only_that_connection(self):
        text = '{"op":"upload-commitments","t":' + "9" * 10_000 + "}"
        framing.send_bytes(self.peer.sock, self.peer.channel.encrypt(text.encode()))
        self.assertTrue(self.peer.closed_by_server())
        self.assertEqual(self.connect(self.founder_identity()).ask(self.upload()), ACCEPTED)


class WhoMaySendWhatTests(CommitmentTestCase):
    def test_member_cannot_upload_even_with_the_founder_signature(self):
        for peer in (self.connect(self.identity("M2")), self.logged_in_member()):
            self.assertEqual(peer.ask(self.upload()), REFUSED)
            self.assertEqual(peer.ask({"op": "upload-vault"}), REFUSED)
        self.assertIsNone(self.server.state.commitments)
        self.assertEqual(self.server.state.ledger, [])
        self.assertIn("M1: received op='upload-commitments' -> REFUSED", self.log_text())

    def test_signed_request_named_upload_vault_never_reaches_the_ledger(self):
        peer = self.logged_in_member()
        request = peer.request(1)
        request["op"] = "upload-vault"
        self.assertEqual(peer.ask(request), REFUSED)
        self.assertEqual(self.server.state.ledger, [])

    def test_founder_cannot_register_log_in_or_send_member_requests(self):
        founder = self.connect(self.founder_identity())
        X_M = register_login_secret("founder", P, Q, G)[1]
        for message in ({"op": "register", "X_M": to_hex(X_M)},
                        {"op": "login-interactive", "R": to_hex(X_M)},
                        {"op": "login-proof", "z": "1"},
                        {"op": "login-noninteractive-start"},
                        {"op": "login-noninteractive-proof", "R": "4", "z": "1"},
                        {"op": "get-commitments"},
                        founder.request(1)):
            self.assertEqual(founder.ask(message), {"op": "refused", "ok": False}, message["op"])
        self.assertEqual(founder.ask({"op": "upload-vault"}), REFUSED)  # M2-14
        self.assertEqual(self.server.state.registered, {})
        self.assertEqual(self.server.state.ledger, [])
        self.assertEqual(founder.ask(self.upload()), ACCEPTED)  # the connection stayed open


class FounderHandshakeTests(CommitmentTestCase):
    def assert_handshake_refused(self, identity, reason):
        try:
            peer = self.connect(identity)
        except (member.HandshakeError, OSError):
            pass
        else:
            self.assertTrue(peer.closed_by_server())
        self.assertIn(reason, self.log_text())

    def test_founder_certificate_signed_by_someone_else_is_refused(self):
        forger = certificates.generate_private_key()
        self.assert_handshake_refused(self.founder_identity(signer=forger),
                                      "founder signature INVALID")

    def test_founder_certificate_for_another_key_is_refused(self):
        other = certificates.generate_private_key()
        self.assert_handshake_refused(self.founder_identity(certified=other),
                                      "is not the founder's own key")

    def test_founder_certificate_without_its_private_key_is_refused(self):
        identity = self.founder_identity()
        identity.private_key = certificates.generate_private_key()
        self.assert_handshake_refused(identity, "member signature INVALID")

    def test_expired_founder_certificate_is_refused(self):
        identity = self.founder_identity()
        pem = identity.certificate["public_key"]
        identity.certificate = certificates.create_certificate(
            self.founder, "founder", pem, "2000-01-01").to_dict()
        self.assert_handshake_refused(identity, "EXPIRED")

    def test_unknown_names_are_still_refused(self):
        for name in ("Founder", "founder ", "founder1", "admin", "M0"):
            key, cert = issue(self.founder, name)
            self.assert_handshake_refused(
                member.Identity(name, key, cert, self.founder.public_key()),
                "does not name a member")
            del self.log.lines[:]


if __name__ == "__main__":
    unittest.main()
