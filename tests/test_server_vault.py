"""M2-14: the founder uploads the signed vault, logged-in members fetch it."""
import json
import secrets
import unittest

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates, framing
from treasury.config import G, GROUP, MAX_FRAME_BYTES, P, Q
from treasury.encoding import canonical_json, sha256, short_sig, to_hex
from treasury.login import register_login_secret
from treasury.requests import sign_request

from tests.test_server_commitments import ACCEPTED, REFUSED, CommitmentTestCase

NOTHING = {"op": "vault", "ok": False}


def element():
    return to_hex(pow(G, secrets.randbelow(Q - 1) + 1, P))


class VaultTestCase(CommitmentTestCase):
    def vault(self, c1=None, c2=None, data=None, key=None, group=GROUP):
        c1 = element() if c1 is None else c1
        c2 = element() if c2 is None else c2
        data = secrets.token_bytes(200) if data is None else data
        transcript = ["vault", group, c1, c2, sha256(data).hex()]
        sig = (key or self.founder).sign(canonical_json(transcript),
                                         ec.ECDSA(hashes.SHA256())).hex()
        return {"op": "upload-vault", "c1": c1, "c2": c2, "file": data.hex(), "sig": sig}

    def get(self, peer, seq=1):
        """Send get-vault as the signed request it is."""
        return peer.ask(sign_request(peer.identity.private_key, GROUP, peer.identity.name,
                                     seq, "get-vault", {}))



def served(upload):
    return {"op": "vault", **{key: upload[key] for key in ("c1", "c2", "file", "sig")}}


class StoreAndServeTests(VaultTestCase):
    def test_store_then_read_returns_the_same_three_items(self):
        data = secrets.token_bytes(500)
        message = self.vault(data=data)
        self.assertEqual(self.founder_connection().ask(message), ACCEPTED)
        reply = self.get(self.logged_in_member())
        self.assertEqual(reply, served(message))
        self.assertEqual(bytes.fromhex(reply["file"]), data)
        # A member can verify the founder's signature itself.
        self.founder.public_key().verify(
            bytes.fromhex(reply["sig"]),
            canonical_json(["vault", GROUP, reply["c1"], reply["c2"], sha256(data).hex()]),
            ec.ECDSA(hashes.SHA256()))
        # Later server code reads the same values.
        self.assertEqual(self.server.state.vault,
                         {key: message[key] for key in ("c1", "c2", "file", "sig")})
        self.assertEqual([r["op"] for r in self.server.state.ledger], ["get-vault"])
        items = f"c1={message['c1'][:8]} c2={message['c2'][:8]} file={message['file'][:8]}"
        text = self.log_text()
        self.assertIn(f"founder upload: upload-vault received: {items} (500 bytes) "
                      f"SHA-256={sha256(data).hex()[:8]} sig={short_sig(message['sig'])}", text)
        self.assertIn(f"M1: get-vault received -> sent {items} (500 bytes) "
                      f"sig={short_sig(message['sig'])}", text)
        # Values are cut short: no log line carries a whole item.
        for key in ("c1", "c2", "file"):
            self.assertNotIn(message[key][:40], text)

    def test_every_logged_in_member_can_read_after_either_login(self):
        message = self.vault()
        self.founder_connection().ask(message)
        self.assertEqual(self.get(self.logged_in_member("M2")), served(message))
        peer = self.connect(self.identity("M3"))
        x_M, X_M = register_login_secret("M3", P, Q, G)
        peer.register(X_M)
        self.assertTrue(peer.ask(peer.nonce_proof("M3", x_M, X_M))["ok"])
        self.assertEqual(self.get(peer), served(message))

    def test_get_before_any_upload_uses_up_seq(self):
        peer = self.logged_in_member()
        self.assertEqual(self.get(peer, 1), NOTHING)
        self.assertIn("get-vault -> nothing sent: nothing uploaded yet", self.log_text())
        message = self.vault()
        self.founder_connection().ask(message)
        self.assertEqual(self.get(peer, 1), NOTHING)
        self.assertEqual(self.get(peer, 2), served(message))

    def test_commitments_and_vault_are_kept_separately(self):
        founder = self.founder_connection()
        commitments, message = self.upload(), self.vault()
        self.assertEqual(founder.ask(commitments), ACCEPTED)
        self.assertEqual(founder.ask(message), ACCEPTED)
        peer = self.logged_in_member()
        self.assertEqual(self.fetch(peer, 1)["C"], commitments["C"])
        self.assertEqual(self.get(peer, 2), served(message))

    def test_a_file_that_nearly_fills_a_frame_goes_both_ways(self):
        # Hex doubles the file; 1500 bytes are left for the other fields.
        message = self.vault(data=secrets.token_bytes((MAX_FRAME_BYTES - 1500) // 2))
        self.assertLess(len(json.dumps(message)) + 28, MAX_FRAME_BYTES)  # nonce and tag
        self.assertEqual(self.founder_connection().ask(message), ACCEPTED)
        self.assertEqual(self.get(self.logged_in_member()), served(message))


class SecondUploadTests(VaultTestCase):
    def test_different_values_are_rejected(self):
        founder = self.founder_connection()
        data = b"first file"
        first = self.vault(data=data)
        self.assertEqual(founder.ask(first), ACCEPTED)
        for second in (self.vault(),
                       self.vault(c2=first["c2"], data=data),
                       self.vault(c1=first["c1"], data=data),
                       self.vault(c1=first["c1"], c2=first["c2"], data=b"other file")):
            self.assertEqual(founder.ask(second), REFUSED)
        self.assertEqual(self.founder_connection().ask(self.vault()), REFUSED)  # new connection
        self.assertEqual(self.get(self.logged_in_member()), served(first))
        self.assertIn("a different vault is already stored", self.log_text())

    def test_identical_upload_again_changes_nothing(self):
        founder = self.founder_connection()
        first = self.vault(data=b"file")
        again = self.vault(c1=first["c1"], c2=first["c2"], data=b"file")  # new signature
        self.assertEqual(founder.ask(first), ACCEPTED)
        self.assertEqual(founder.ask(again), ACCEPTED)
        self.assertEqual(self.server.state.vault["sig"], first["sig"])
        self.assertIn("same values already stored", self.log_text())


class BadUploadTests(VaultTestCase):
    def setUp(self):
        super().setUp()
        self.peer = self.founder_connection()

    def assert_refused(self, message, reason):
        del self.log.lines[:]
        self.assertEqual(self.peer.ask(message), REFUSED, reason)
        self.assertIsNone(self.server.state.vault)
        self.assertIn("founder upload: upload-vault received -> REJECTED", self.log_text())
        self.assertIn(reason, self.log_text())

    def test_changed_item_is_rejected(self):
        for key in ("c1", "c2"):
            message = self.vault()
            message[key] = to_hex(int(message[key], 16) * G % P)  # still a group element
            self.assert_refused(message, "founder signature INVALID")
        message = self.vault(data=b"abc")
        for changed in (b"abd", b"abc\0", b"ab"):
            message["file"] = changed.hex()
            self.assert_refused(message, "founder signature INVALID")

    def test_swapped_c1_and_c2_are_rejected(self):
        message = self.vault()
        message["c1"], message["c2"] = message["c2"], message["c1"]
        self.assert_refused(message, "founder signature INVALID")

    def test_wrong_signer_is_rejected(self):
        self.assert_refused(self.vault(key=certificates.generate_private_key()),
                            "founder signature INVALID")

    def test_signature_for_another_group_is_rejected(self):
        self.assert_refused(self.vault(group="1-2-3"), "founder signature INVALID")

    def test_signature_must_be_lowercase_hex(self):
        for change in (str.upper, lambda sig: sig[:2] + " " + sig[2:], lambda sig: "zz",
                       lambda sig: "", lambda sig: None, lambda sig: 5):
            message = self.vault()
            message["sig"] = change(message["sig"])
            self.assert_refused(message, "founder signature INVALID")

    def test_signed_invalid_element_is_rejected(self):
        # 0, 1, p-1 (order 2) and p are not in the subgroup of order q.
        for key in ("c1", "c2"):
            for bad in (0, 1, P - 1, P, P + 4):
                self.assert_refused(self.vault(**{key: to_hex(bad)}),
                                    f"{key}={to_hex(bad)[:8]} is not a group element")

    def test_element_spelling(self):
        good = element()
        upper = to_hex(P - 2).upper()  # certainly has letters
        for key in ("c1", "c2"):
            for bad in (upper, "0x" + good, "0" + good, " " + good, good + "\n", "", "xyz",
                        "f" * 100_000, 4, True, None, ["4"], {"4": 4}):
                message = self.vault()
                message[key] = bad
                self.assert_refused(message, "is not lowercase hex without leading zeros")

    def test_file_spelling(self):
        for bad in ("", "a", "abc", "AB", "0xab", "ab cd", "abcd\n", "zz", "\n\n",
                    12, True, None, ["ab"], {"ab": 1}):
            message = self.vault()
            message["file"] = bad
            self.assert_refused(message, "is not lowercase hex of at least one whole byte")
        for line in self.log.lines:
            self.assertNotIn("\n", line)

    def test_missing_fields_and_connection_stays_usable(self):
        for field in ("c1", "c2", "file", "sig"):
            message = self.vault()
            del message[field]
            self.assertEqual(self.peer.ask(message), REFUSED, field)
        self.assertEqual(self.peer.ask({"op": "upload-vault"}), REFUSED)
        self.assertIsNone(self.server.state.vault)
        self.assertEqual(self.peer.ask(self.vault()), ACCEPTED)

    def test_unreadable_frames_close_only_that_connection(self):
        too_deep = "[" * 100_000 + "]" * 100_000
        for text in ('{"op":"upload-vault","file":' + too_deep + "}",
                     '{"op":"upload-vault","c1":' + "9" * 10_000 + "}",
                     "not json", '["upload-vault"]', '{"op":5}'):
            # As the first frame of a connection, and after an upload on it.
            for upload_first in (False, True):
                peer = self.founder_connection()
                if upload_first:
                    self.assertEqual(peer.ask({"op": "upload-vault"}), REFUSED)
                framing.send_bytes(peer.sock, text.encode())
                # Either the server closes the connection or it refuses the upload.
                try:
                    reply = peer.receive()
                except ConnectionError:
                    reply = None
                self.assertIn(reply, (None, REFUSED), text[:40])
        self.assertIsNone(self.server.state.vault)
        self.assertEqual(self.founder_connection().ask(self.vault()), ACCEPTED)


class WhoMaySendWhatTests(VaultTestCase):
    def test_member_cannot_upload_even_with_the_founder_signature(self):
        for peer in (self.connect(self.identity("M2")), self.logged_in_member()):
            self.assertEqual(peer.ask(self.vault()), REFUSED)
        self.assertIsNone(self.server.state.vault)
        self.assertEqual(self.server.state.ledger, [])
        self.assertIn("M1: received op='upload-vault' -> REFUSED", self.log_text())

    def test_get_without_login_is_refused(self):
        self.founder_connection().ask(self.vault())
        peer = self.connect(self.identity())
        self.assertEqual(self.get(peer), NOTHING)
        peer.register(register_login_secret("M1", P, Q, G)[1])  # registered is not logged in
        self.assertEqual(self.get(peer, 2), NOTHING)
        self.assertIn("request op='get-vault' REJECTED: not logged in", self.log_text())
        self.assertEqual(self.server.state.ledger, [])

    def test_get_vault_must_be_a_signed_request(self):
        message = self.vault()
        self.founder_connection().ask(message)
        peer = self.logged_in_member()
        self.assertEqual(peer.ask({"op": "get-vault"}), NOTHING)  # unsigned
        forged = sign_request(certificates.generate_private_key(), GROUP, "M1", 1,
                              "get-vault", {})
        self.assertEqual(peer.ask(forged), NOTHING)
        other_name = sign_request(peer.identity.private_key, GROUP, "M2", 1, "get-vault", {})
        self.assertEqual(peer.ask(other_name), NOTHING)
        renamed = sign_request(peer.identity.private_key, GROUP, "M1", 1, "get-commitments", {})
        renamed["op"] = "get-vault"
        self.assertEqual(peer.ask(renamed), NOTHING)
        for seq, body in (("1", {}), (True, {}), (None, {}), (1, []), (1, "x")):
            bad = {"op": "get-vault", "seq": seq, "body": body, "sig": "00"}
            self.assertEqual(peer.ask(bad), NOTHING, (seq, body))
        self.assertEqual(self.server.state.ledger, [])
        self.assertEqual(self.get(peer, 1), served(message))
        self.assertEqual(self.get(peer, 1), NOTHING)  # replayed seq
        self.assertEqual([r["op"] for r in self.server.state.ledger], ["get-vault"])

    def test_founder_connection_cannot_get_the_vault(self):
        signed = sign_request(self.founder, GROUP, "founder", 1, "get-vault", {})
        for message in ({"op": "get-vault"}, signed):
            founder = self.founder_connection()
            self.assertEqual(founder.ask(self.vault(c1="4", c2="4", data=b"f")), ACCEPTED)
            founder.send(message)
            self.assertTrue(founder.closed_by_server())
        self.assertEqual(self.server.state.ledger, [])


if __name__ == "__main__":
    unittest.main()
