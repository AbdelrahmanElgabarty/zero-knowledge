"""Founder setup: the server and each member create their own key pair; the
founder signs only the public key it receives (handout M1, section 1)."""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from treasury import certificates as certs, founder, member, server
from treasury.config import GROUP, program_dir
from treasury.encoding import short_sig

REPO = pathlib.Path(__file__).resolve().parents[1]
NAMES = ["server", "M1", "M2"]


class Log:
    def __init__(self):
        self.lines = []

    def info(self, message, *args):
        self.lines.append(message % args if args else message)

    warning = error = info

    def text(self):
        return "\n".join(self.lines)


class InTempRuntime(unittest.TestCase):
    """Run with a temporary working directory, so runtime/ is a fresh folder."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        old = os.getcwd()
        os.chdir(self.tmp.name)
        self.addCleanup(os.chdir, old)


class OwnKeyPairTests(InTempRuntime):
    def test_server_and_member_create_their_own_key_pair(self):
        for name, create in (("server", server.create_key_pair), ("M1", member.create_key_pair)):
            with self.subTest(name):
                log = Log()
                create(program_dir(name), log)
                private_pem = (program_dir(name) / certs.PRIVATE_KEY_FILE).read_bytes()
                public_pem = (program_dir(name) / certs.PUBLIC_KEY_FILE).read_text()
                key = certs.load_private_key(private_pem)
                self.assertEqual(key.curve.name, "secp256r1")
                self.assertEqual(certs.public_key_to_pem(key.public_key()), public_pem)
                self.assertIn("created own P-256 key pair, public key hash", log.text())
                self.assertNotIn("PRIVATE", log.text())
                self.assertNotIn(private_pem.decode().splitlines()[1][:20], log.text())

    def test_a_new_key_pair_removes_the_certificate_of_the_old_key(self):
        folder = program_dir("M1")
        certs.create_own_key_pair(folder)
        (folder / "cert.json").write_text("{}")
        certs.create_own_key_pair(folder)
        self.assertFalse((folder / "cert.json").exists())


class FounderIssueTests(InTempRuntime):
    def keygen_all(self):
        for name in NAMES:
            certs.create_own_key_pair(program_dir(name))

    def test_founder_certifies_the_supplied_public_key_and_never_reads_a_private_key(self):
        self.keygen_all()
        founder_key = founder.founder_key_pair(Log())
        reads = []
        real_read_text, real_read_bytes = pathlib.Path.read_text, pathlib.Path.read_bytes

        def read_text(path, *a, **k):
            reads.append(path.name)
            return real_read_text(path, *a, **k)

        def read_bytes(path, *a, **k):
            reads.append(path.name)
            return real_read_bytes(path, *a, **k)

        log = Log()
        with mock.patch.object(pathlib.Path, "read_text", read_text), \
                mock.patch.object(pathlib.Path, "read_bytes", read_bytes), \
                mock.patch.object(certs, "load_private_key", side_effect=AssertionError), \
                mock.patch.object(certs, "generate_private_key", side_effect=AssertionError), \
                mock.patch("subprocess.run", side_effect=AssertionError):
            self.assertTrue(founder.issue_certificates(founder_key, 2, "2099-12-31", log))
        self.assertNotIn(certs.PRIVATE_KEY_FILE, reads)

        founder_pub = certs.load_public_key((program_dir("founder") / "founder.pub").read_text())
        for name in NAMES:
            folder = program_dir(name)
            cert = json.loads((folder / "cert.json").read_text())
            own_key = certs.load_private_key((folder / certs.PRIVATE_KEY_FILE).read_bytes())
            self.assertEqual(cert["public_key"], certs.public_key_to_pem(own_key.public_key()))
            self.assertEqual(cert["group"], GROUP)
            self.assertEqual(cert["expires"], "2099-12-31")
            self.assertTrue(certs.verify_certificate(cert, founder_pub, name))
            self.assertTrue((folder / "founder.pub").exists())
            self.assertIn(f"sig {short_sig(cert['sig'])}, written to", log.text())
        self.assertEqual(sorted(p.name for p in program_dir("founder").iterdir()),
                         ["founder.pub", "founder_private.pem"])
        self.assertIn("received public key of M1: hash ", log.text())
        self.assertRegex(log.text(), r"issued certificate to M1: group .*public key hash "
                                     r"[0-9a-f]{8}, signed bytes hash [0-9a-f]{8}, sig [0-9a-f]+")
        self.assertNotIn("PRIVATE KEY", log.text())

    def test_missing_public_key_names_the_command_and_writes_no_certificate(self):
        certs.create_own_key_pair(program_dir("server"))
        certs.create_own_key_pair(program_dir("M1"))  # M2 has not run --keygen
        log = Log()
        with mock.patch("subprocess.run", side_effect=AssertionError):
            ok = founder.issue_certificates(founder.founder_key_pair(Log()), 2,
                                            "2099-12-31", log)
        self.assertFalse(ok)
        self.assertIn("no certificate for M2: ", log.text())
        self.assertIn("is missing: run python -m treasury.member --name M2 --keygen", log.text())
        for name in NAMES:
            self.assertFalse((program_dir(name) / "cert.json").exists(), name)

    def test_bad_public_key_files_are_refused_with_one_line_and_no_certificate(self):
        p384 = certs.public_key_to_pem(ec.generate_private_key(ec.SECP384R1()).public_key())
        rsa_pem = certs.public_key_to_pem(
            rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key())
        cases = {
            "empty": (b"", "is not a PEM public key"),
            "garbage": (b"\xff\x00 not a key \n", "is not a PEM public key"),
            "P-384": (p384.encode(), "is not a P-256 key (curve secp384r1)"),
            "RSA": (rsa_pem.encode(), "is not an elliptic-curve key"),
        }
        for label, (content, why) in cases.items():
            with self.subTest(label):
                self.keygen_all()
                (program_dir("M1") / certs.PUBLIC_KEY_FILE).write_bytes(content)
                log = Log()
                ok = founder.issue_certificates(founder.founder_key_pair(Log()), 2,
                                                "2099-12-31", log)
                self.assertFalse(ok)
                bad_lines = [line for line in log.lines if line.startswith("no certificate for")]
                self.assertEqual(len(bad_lines), 1)
                self.assertIn("no certificate for M1: ", bad_lines[0])
                self.assertIn(why, bad_lines[0])
                for name in NAMES:
                    self.assertFalse((program_dir(name) / "cert.json").exists(), name)

    def test_founder_keeps_its_key_pair_until_runtime_is_deleted(self):
        first = founder.founder_key_pair(Log())
        again = founder.founder_key_pair(Log())
        self.assertEqual(certs.public_key_to_pem(first.public_key()),
                         certs.public_key_to_pem(again.public_key()))
        shutil.rmtree(program_dir("founder"))
        new = founder.founder_key_pair(Log())
        self.assertNotEqual(certs.public_key_to_pem(first.public_key()),
                            certs.public_key_to_pem(new.public_key()))


class FounderCommandLineTests(InTempRuntime):
    """The README order, as separate processes: keygens, then ONE founder run."""

    def run_program(self, *args):
        env = dict(os.environ, PYTHONPATH=str(REPO))
        return subprocess.run([sys.executable, "-m", *args], env=env, capture_output=True,
                              text=True, timeout=120)

    def test_keygens_then_one_founder_run_issues_everything(self):
        self.assertEqual(self.run_program("treasury.server", "--keygen").returncode, 0)
        self.assertEqual(self.run_program("treasury.member", "--name", "M1", "--keygen").returncode, 0)
        keys = {n: (program_dir(n) / certs.PRIVATE_KEY_FILE).read_bytes() for n in ("server", "M1")}
        result = self.run_program("treasury.founder", "--t", "1", "--n", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("founder key pair created", result.stderr)
        self.assertIn("issued certificate to server", result.stderr)
        self.assertIn("issued certificate to M1", result.stderr)
        founder_pub = certs.load_public_key((program_dir("founder") / "founder.pub").read_text())
        for name in ("server", "M1"):
            cert = json.loads((program_dir(name) / "cert.json").read_text())
            self.assertTrue(certs.verify_certificate(cert, founder_pub, name))
            self.assertEqual((program_dir(name) / "founder.pub").read_text(),
                             (program_dir("founder") / "founder.pub").read_text())
            self.assertEqual((program_dir(name) / certs.PRIVATE_KEY_FILE).read_bytes(), keys[name])
        for log_file in pathlib.Path("runtime/logs").iterdir():
            self.assertNotIn("PRIVATE KEY", log_file.read_text())

    def test_missing_keys_log_one_line_per_program_with_the_keygen_command(self):
        self.assertEqual(self.run_program("treasury.server", "--keygen").returncode, 0)
        result = self.run_program("treasury.founder", "--t", "1", "--n", "2")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        for name in ("M1", "M2"):
            lines = [l for l in result.stderr.splitlines() if f"no certificate for {name}:" in l]
            self.assertEqual(len(lines), 1)
            self.assertIn(f"python -m treasury.member --name {name} --keygen", lines[0])
        self.assertNotIn("no certificate for server", result.stderr)
        self.assertFalse((program_dir("server") / "cert.json").exists())
        self.assertFalse((program_dir("server") / "founder.pub").exists())

    def test_repeated_founder_run_keeps_keys_and_reissues_valid_certificates(self):
        self.run_program("treasury.server", "--keygen")
        self.run_program("treasury.member", "--name", "M1", "--keygen")
        self.run_program("treasury.founder", "--t", "1", "--n", "1")
        founder_pem = (program_dir("founder") / "founder.pub").read_text()
        private = (program_dir("M1") / certs.PRIVATE_KEY_FILE).read_bytes()
        result = self.run_program("treasury.founder", "--t", "1", "--n", "1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("founder key pair loaded", result.stderr)
        self.assertEqual((program_dir("founder") / "founder.pub").read_text(), founder_pem)
        self.assertEqual((program_dir("M1") / certs.PRIVATE_KEY_FILE).read_bytes(), private)
        cert = json.loads((program_dir("M1") / "cert.json").read_text())
        self.assertTrue(certs.verify_certificate(cert, certs.load_public_key(founder_pem), "M1"))

    def test_bad_public_key_exits_non_zero_without_a_traceback(self):
        self.run_program("treasury.server", "--keygen")
        program_dir("M1").mkdir(parents=True)
        (program_dir("M1") / certs.PUBLIC_KEY_FILE).write_text("garbage")
        result = self.run_program("treasury.founder", "--t", "1", "--n", "1")
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("Traceback", result.stderr)
        self.assertIn("no certificate for M1:", result.stderr)
        self.assertFalse((program_dir("server") / "cert.json").exists())


class ShortSigTests(unittest.TestCase):
    def test_shows_r_not_the_der_header(self):
        key = ec.generate_private_key(ec.SECP256R1())
        first = key.sign(b"one", ec.ECDSA(hashes.SHA256())).hex()
        second = key.sign(b"two", ec.ECDSA(hashes.SHA256())).hex()
        for sig in (first, second):
            r, _ = decode_dss_signature(bytes.fromhex(sig))
            self.assertEqual(short_sig(sig), format(r, "x")[:8])
            self.assertNotEqual(short_sig(sig), sig[:8])  # not the DER header 3045...
        self.assertNotEqual(short_sig(first), short_sig(second))
        self.assertEqual(short_sig(bytes.fromhex(first)), short_sig(first))

    def test_fallbacks(self):
        self.assertEqual(short_sig(""), "")
        self.assertEqual(short_sig("abcdef0123456789"), "abcdef01")  # not DER: raw prefix
        self.assertEqual(short_sig("zz\nfake"), repr("zz\nfake"[:8]))  # not hex: repr
        self.assertEqual(short_sig(None), "NoneType")

class FounderShareDistributionTests(InTempRuntime):
    def test_distribute_shares_writes_private_files_and_never_stores_secret(self):
        from treasury.config import Q
        from treasury.encoding import to_hex

        log = Log()
        coefficients = founder.distribute_shares(t=3, n=5, log=log)
        self.assertEqual(len(coefficients), 3)
        secret_hex = to_hex(coefficients[0])

        for i in range(1, 6):
            share_path = program_dir(f"M{i}") / founder.SHARE_FILE
            self.assertTrue(share_path.exists())
            data = json.loads(share_path.read_text(encoding="utf-8"))
            self.assertEqual(data["group"], GROUP)
            self.assertEqual(data["index"], i)
            self.assertEqual(data["name"], f"M{i}")
            share_int = int(data["share"], 16)
            self.assertTrue(0 <= share_int < Q)
            self.assertNotIn(data["share"], log.text())

        # Secret s and polynomial coefficients must not exist in any file or log
        for coeff in coefficients:
            coeff_hex = to_hex(coeff)
            self.assertNotIn(coeff_hex, log.text())
            for file_path in pathlib.Path("runtime").rglob("*"):
                if file_path.is_file():
                    self.assertNotIn(coeff_hex, file_path.read_text(encoding="utf-8", errors="ignore"))
        self.assertNotIn(secret_hex, log.text())

class FounderCommitmentsTests(InTempRuntime):
    def test_signed_commitments_reject_tampered_value(self):
        from treasury.config import G, P, Q
        from treasury.encoding import to_hex
        from treasury.sharing import make_commitments, make_shares

        log = Log()
        founder_key = founder.founder_key_pair(log)
        coeffs, _ = make_shares(12345, t=3, n=5, q=Q)
        commitments = make_commitments(coeffs, P, G)
        msg = founder.sign_commitments(founder_key, 3, 5, commitments)
        self.assertEqual(msg["op"], "upload-commitments")
        self.assertTrue(founder.verify_commitments_signature(
            founder_key.public_key(), 3, 5, msg["C"], msg["sig"]))

        tampered = list(msg["C"])
        tampered[0] = to_hex((commitments[0] + 1) % P)
        self.assertFalse(founder.verify_commitments_signature(
            founder_key.public_key(), 3, 5, tampered, msg["sig"]))

    def test_uploads_commitments_to_running_server(self):
        import socket
        import threading
        from treasury.config import P
        from treasury.encoding import to_hex

        log = Log()
        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(log)
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", log))
        self.assertFalse((program_dir("founder") / "cert.json").exists())

        server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        coefficients = founder.distribute_shares(3, 5, log)
        with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as sock:
            commitments = founder.upload_commitments(sock, founder_key, 3, 5, coefficients, log)
            # A tampered upload on the same plain connection is rejected
            bad_msg = founder.sign_commitments(founder_key, 3, 5, commitments)
            bad_msg["C"][0] = to_hex((commitments[0] + 1) % P)
            bad_reply = founder.send_upload(sock, bad_msg)
            self.assertEqual(bad_reply, {"op": "upload-result", "ok": False})

        self.assertIsNotNone(srv.state.commitments)
        self.assertEqual(srv.state.commitments["t"], 3)
        self.assertEqual(srv.state.commitments["n"], 5)
        self.assertEqual(srv.state.commitments["C"], [to_hex(c) for c in commitments])
        self.assertNotIn("handshake REFUSED", server_log.text())
        self.assertIn("ACCEPTED", log.text())

    def test_phase2_cli_uploads_commitments_to_running_server(self):
        import threading

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", Log()))

        server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        env = dict(os.environ, PYTHONPATH=str(REPO))
        result = subprocess.run(
            [sys.executable, "-m", "treasury.founder", "--vault", "--t", "3", "--n", "5",
             "--port", str(srv.port)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(srv.state.commitments)
        self.assertEqual(srv.state.commitments["t"], 3)
        self.assertEqual(srv.state.commitments["n"], 5)
        self.assertEqual(len(srv.state.commitments["C"]), 3)
        self.assertFalse((program_dir("founder") / "cert.json").exists())
        self.assertNotIn("handshake REFUSED", server_log.text())

class FounderVaultTests(InTempRuntime):
    def test_sign_vault_and_tamper_detection(self):
        from treasury.config import G, P

        log = Log()
        founder_key = founder.founder_key_pair(log)
        c1 = pow(G, 11, P)
        c2 = pow(G, 19, P)
        encrypted_file = b"fake-ciphertext-bytes"

        msg = founder.sign_vault(founder_key, c1, c2, encrypted_file)
        self.assertEqual(msg["op"], "upload-vault")
        self.assertEqual(bytes.fromhex(msg["file"]), encrypted_file)
        self.assertTrue(founder.verify_vault_signature(
            founder_key.public_key(), msg["c1"], msg["c2"], encrypted_file, msg["sig"]))
        self.assertFalse(founder.verify_vault_signature(
            founder_key.public_key(), msg["c1"], msg["c2"], b"tampered", msg["sig"]))
        # The signed bytes are the canonical JSON of ["vault", GROUP, c1, c2, file]
        # (Overview: GROUP in every signed message, one encoding for everything signed).
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from treasury.config import GROUP
        from treasury.encoding import canonical_json
        founder_key.public_key().verify(
            bytes.fromhex(msg["sig"]),
            canonical_json(["vault", GROUP, msg["c1"], msg["c2"], encrypted_file.hex()]),
            ec.ECDSA(hashes.SHA256()))

    def test_upload_vault_on_same_connection_and_decrypt_with_t_shares(self):
        import threading
        from treasury.config import P, Q
        from treasury.sharing import lagrange_coefficient
        from treasury.vault import open_vault

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", Log()))

        server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        vault_input = pathlib.Path("secret_doc.txt")
        plaintext = b"Club treasury secret for M2-11 integration test.\n"
        vault_input.write_bytes(plaintext)

        env = dict(os.environ, PYTHONPATH=str(REPO))
        result = subprocess.run(
            [sys.executable, "-m", "treasury.founder", "--vault", "--t", "3", "--n", "5",
             "--port", str(srv.port), "--vault-file", str(vault_input)],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(srv.state.commitments)
        self.assertIsNotNone(srv.state.vault)

        c1 = int(srv.state.vault["c1"], 16)
        c2 = int(srv.state.vault["c2"], 16)
        blob = bytes.fromhex(srv.state.vault["file"])
        shares = {
            i: int(json.loads((program_dir(f"M{i}") / founder.SHARE_FILE).read_text())["share"], 16)
            for i in range(1, 6)
        }
        # Decrypt with two different 3-member subsets using Lagrange in the exponent
        for subset in ([1, 3, 5], [2, 4, 5]):
            D = 1
            for i in subset:
                d_i = pow(c1, shares[i], P)
                lam = lagrange_coefficient(i, subset, Q)
                D = (D * pow(d_i, lam, P)) % P
            m = (c2 * pow(D, -1, P)) % P
            self.assertEqual(open_vault(m, blob), plaintext)

class FounderEraseSecretsTests(InTempRuntime):
    def test_run_vault_setup_erases_all_five_secrets_from_memory_and_disk(self):
        import threading
        from treasury import vault
        from treasury.encoding import to_hex

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        log = Log()
        founder_key = founder.founder_key_pair(log)
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", log))

        server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        captured_coeffs_ref = []
        captured_secrets_hex = []
        real_distribute = founder.distribute_shares
        real_new_vault = founder.new_vault
        real_randbelow = vault.secrets.randbelow

        def spy_distribute(t, n, logger, **options):
            coeffs = real_distribute(t, n, logger, **options)
            captured_coeffs_ref.append(coeffs)
            captured_secrets_hex.extend(to_hex(c) for c in coeffs)
            return coeffs

        def spy_randbelow(upper):
            val = real_randbelow(upper)
            captured_secrets_hex.append(to_hex(val + 1))  # u and r are randbelow(q - 1) + 1
            return val

        def spy_new_vault(h, plaintext):
            with mock.patch.object(vault.secrets, "randbelow", side_effect=spy_randbelow):
                return real_new_vault(h, plaintext)

        with mock.patch.object(founder, "distribute_shares", side_effect=spy_distribute), \
                mock.patch.object(founder, "new_vault", side_effect=spy_new_vault):
            founder.run_vault_setup(
                founder_key, 3, 5, "127.0.0.1", srv.port, b"secret-doc", log)

        # In-memory polynomial coefficients list was overwritten and cleared
        self.assertEqual(captured_coeffs_ref[0], [])
        self.assertIn("erased setup secrets", log.text())

        # None of s, a_1, a_2, u, r exist in logs or any file under runtime/
        self.assertEqual(len(captured_secrets_hex), 5)
        for secret_hex in captured_secrets_hex:
            self.assertNotIn(secret_hex, log.text())
            self.assertNotIn(secret_hex, server_log.text())
            for file_path in pathlib.Path("runtime").rglob("*"):
                if file_path.is_file():
                    content = file_path.read_text(encoding="utf-8", errors="ignore")
                    self.assertNotIn(secret_hex, content)

class FounderParameterizedTests(InTempRuntime):
    def test_full_setup_and_decrypt_for_other_t_and_n(self):
        import threading
        from treasury.config import G, P, Q
        from treasury.sharing import lagrange_coefficient, verify_share
        from treasury.vault import open_vault

        for t, n in [(2, 4), (4, 5)]:
            with self.subTest(t=t, n=n):
                if pathlib.Path("runtime").exists():
                    shutil.rmtree("runtime")

                certs.create_own_key_pair(program_dir("server"))
                for i in range(1, n + 1):
                    certs.create_own_key_pair(program_dir(f"M{i}"))
                log = Log()
                founder_key = founder.founder_key_pair(log)
                self.assertTrue(founder.issue_certificates(founder_key, n, "2099-12-31", log))

                server_log = Log()
                srv_identity = server.load_identity(
                    program_dir("server"), program_dir("server") / "founder.pub")
                srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
                threading.Thread(target=srv.serve_forever, daemon=True).start()
                self.addCleanup(srv.close)

                plaintext = f"Vault secret for t={t}, n={n}\n".encode("utf-8")
                founder.run_vault_setup(
                    founder_key, t, n, "127.0.0.1", srv.port, plaintext, log)

                self.assertEqual(srv.state.commitments["t"], t)
                self.assertEqual(srv.state.commitments["n"], n)
                commitments = [int(c, 16) for c in srv.state.commitments["C"]]
                self.assertEqual(len(commitments), t)

                shares = {}
                for i in range(1, n + 1):
                    share_file = program_dir(f"M{i}") / founder.SHARE_FILE
                    self.assertTrue(share_file.exists())
                    shares[i] = int(json.loads(share_file.read_text())["share"], 16)
                    self.assertTrue(verify_share(shares[i], i, commitments, P, Q, G))
                self.assertFalse((program_dir(f"M{n + 1}") / founder.SHARE_FILE).exists())

                c1 = int(srv.state.vault["c1"], 16)
                c2 = int(srv.state.vault["c2"], 16)
                blob = bytes.fromhex(srv.state.vault["file"])
                subset = list(range(1, t + 1))
                D = 1
                for i in subset:
                    d_i = pow(c1, shares[i], P)
                    lam = lagrange_coefficient(i, subset, Q)
                    D = (D * pow(d_i, lam, P)) % P
                m = (c2 * pow(D, -1, P)) % P
                self.assertEqual(open_vault(m, blob), plaintext)

class FounderA6WeakModeTests(InTempRuntime):
    def test_weak_no_share_check_gives_only_m4_a_bad_share(self):
        from treasury.config import G, P, Q
        from treasury.sharing import make_commitments, verify_share

        log = Log()
        coeffs = founder.distribute_shares(t=3, n=5, log=log, weak="no-share-check")
        commitments = make_commitments(coeffs, P, G)
        self.assertIn("WEAK MODE: no-share-check", log.text())

        for i in range(1, 6):
            data = json.loads((program_dir(f"M{i}") / founder.SHARE_FILE).read_text())
            ok = verify_share(int(data["share"], 16), i, commitments, P, Q, G)
            if i == 4:
                self.assertFalse(ok)
            else:
                self.assertTrue(ok)

    def test_secure_mode_gives_all_members_valid_shares(self):
        from treasury.config import G, P, Q
        from treasury.sharing import make_commitments, verify_share

        log = Log()
        coeffs = founder.distribute_shares(t=3, n=5, log=log, weak=None)
        commitments = make_commitments(coeffs, P, G)
        self.assertNotIn("WEAK MODE", log.text())
        for i in range(1, 6):
            data = json.loads((program_dir(f"M{i}") / founder.SHARE_FILE).read_text())
            self.assertTrue(verify_share(int(data["share"], 16), i, commitments, P, Q, G))

    def test_cli_weak_no_share_check_uploads_real_commitments_and_corrupts_m4(self):
        import threading
        from treasury.config import G, P, Q
        from treasury.sharing import verify_share

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", Log()))

        server_log = Log()
        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, server_log, "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        env = dict(os.environ, PYTHONPATH=str(REPO))
        result = subprocess.run(
            [sys.executable, "-m", "treasury.founder", "--vault", "--t", "3", "--n", "5",
             "--port", str(srv.port), "--weak", "no-share-check"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("WEAK MODE: no-share-check", result.stderr)

        commitments = [int(c, 16) for c in srv.state.commitments["C"]]
        for i in range(1, 6):
            share_int = int(json.loads(
                (program_dir(f"M{i}") / founder.SHARE_FILE).read_text())["share"], 16)
            ok = verify_share(share_int, i, commitments, P, Q, G)
            self.assertEqual(ok, i != 4)

    def test_cli_cheat_m4_corrupts_m4_without_weak(self):
        """Step 4 of A6: the founder cheats again while nothing runs with --weak."""
        import threading
        from treasury.config import G, P, Q
        from treasury.sharing import verify_share

        certs.create_own_key_pair(program_dir("server"))
        for i in range(1, 6):
            certs.create_own_key_pair(program_dir(f"M{i}"))
        founder_key = founder.founder_key_pair(Log())
        self.assertTrue(founder.issue_certificates(founder_key, 5, "2099-12-31", Log()))

        srv_identity = server.load_identity(
            program_dir("server"), program_dir("server") / "founder.pub")
        srv = server.Server(srv_identity, Log(), "127.0.0.1", 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.close)

        env = dict(os.environ, PYTHONPATH=str(REPO))
        result = subprocess.run(
            [sys.executable, "-m", "treasury.founder", "--vault", "--t", "3", "--n", "5",
             "--port", str(srv.port), "--cheat", "M4"],
            env=env, capture_output=True, text=True, timeout=120,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("CHEATING (--cheat M4)", result.stderr)
        self.assertNotIn("WEAK MODE", result.stderr)

        commitments = [int(c, 16) for c in srv.state.commitments["C"]]
        for i in range(1, 6):
            share_int = int(json.loads(
                (program_dir(f"M{i}") / founder.SHARE_FILE).read_text())["share"], 16)
            self.assertEqual(verify_share(share_int, i, commitments, P, Q, G), i != 4)

if __name__ == "__main__":
    unittest.main()
