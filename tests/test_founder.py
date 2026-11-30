"""Founder setup: the server and each member create their own key pair; the
founder signs only the public key it receives (handout M1, section 1)."""
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from cryptography.hazmat.primitives.asymmetric import ec

from treasury import certificates as certs, founder, member, server
from treasury.config import GROUP, program_dir

REPO = pathlib.Path(__file__).resolve().parents[1]


class Log:
    def __init__(self):
        self.lines = []

    def info(self, message, *args):
        self.lines.append(message % args if args else message)

    warning = error = info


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
                text = "\n".join(log.lines)
                self.assertIn("created own P-256 key pair, public key hash", text)
                self.assertNotIn("PRIVATE", text)
                self.assertNotIn(private_pem.decode().splitlines()[1][:20], text)

    def test_a_new_key_pair_removes_the_certificate_of_the_old_key(self):
        folder = program_dir("M1")
        certs.create_own_key_pair(folder)
        (folder / "cert.json").write_text("{}")
        certs.create_own_key_pair(folder)
        self.assertFalse((folder / "cert.json").exists())


class FounderIssueTests(InTempRuntime):
    def program_keygen(self, name, log):
        """Stand-in for the program's own --keygen process."""
        self.keygen_calls.append(name)
        certs.create_own_key_pair(program_dir(name))

    def test_founder_certifies_the_supplied_public_key_and_never_reads_a_private_key(self):
        self.keygen_calls = []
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
                mock.patch.object(certs, "generate_private_key",
                                  wraps=certs.generate_private_key) as generated:
            founder.issue_certificates(2, "2099-12-31", log, keygen=self.program_keygen)
        # The founder generated exactly one key, its own; the others were made
        # inside each program's own key generation.
        self.assertEqual(generated.call_count, 1 + len(self.keygen_calls))
        self.assertEqual(self.keygen_calls, ["server", "M1", "M2"])
        self.assertNotIn(certs.PRIVATE_KEY_FILE, reads)

        founder_pub = certs.load_public_key((program_dir("founder") / "founder.pub").read_text())
        for name in ("server", "M1", "M2"):
            folder = program_dir(name)
            cert = json.loads((folder / "cert.json").read_text())
            own_key = certs.load_private_key((folder / certs.PRIVATE_KEY_FILE).read_bytes())
            self.assertEqual(cert["public_key"], certs.public_key_to_pem(own_key.public_key()))
            self.assertEqual(cert["group"], GROUP)
            self.assertEqual(cert["expires"], "2099-12-31")
            self.assertTrue(certs.verify_certificate(cert, founder_pub, name))
            self.assertTrue((folder / "founder.pub").exists())
        # Only the founder's own private key is in the founder folder.
        self.assertEqual(sorted(p.name for p in program_dir("founder").iterdir()),
                         ["founder.pub", "founder_private.pem"])

        text = "\n".join(log.lines)
        self.assertIn("received public key of M1: hash ", text)
        self.assertRegex(text, r"issued certificate to M1: group .*public key hash [0-9a-f]{8}, "
                               r"signed bytes hash [0-9a-f]{8}, sig [0-9a-f]{8}")
        self.assertNotIn("PRIVATE KEY", text)

    def test_an_existing_public_key_is_signed_without_new_key_generation(self):
        self.keygen_calls = []
        public_pem = certs.create_own_key_pair(program_dir("server"))
        founder.issue_certificates(0, "2099-12-31", Log(), keygen=self.program_keygen)
        self.assertEqual(self.keygen_calls, [])
        cert = json.loads((program_dir("server") / "cert.json").read_text())
        self.assertEqual(cert["public_key"], public_pem)

    def test_a_public_key_that_is_not_p256_is_refused(self):
        folder = program_dir("server")
        folder.mkdir(parents=True)
        other = ec.generate_private_key(ec.SECP384R1()).public_key()
        (folder / certs.PUBLIC_KEY_FILE).write_text(certs.public_key_to_pem(other))
        with self.assertRaises(ValueError):
            founder.issue_certificates(0, "2099-12-31", Log(), keygen=self.program_keygen)
        self.assertFalse((folder / "cert.json").exists())


class FounderRunsProgramKeygenTests(InTempRuntime):
    def test_setup_runs_each_programs_own_keygen_in_a_separate_process(self):
        env = dict(os.environ, PYTHONPATH=str(REPO))
        result = subprocess.run([sys.executable, "-m", "treasury.founder", "--reset", "--t", "1", "--n", "1"],
                                env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        founder_log = pathlib.Path("runtime/logs/founder.log").read_text()
        self.assertIn("server has no public key yet: starting its own key generation", founder_log)
        self.assertIn("issued certificate to M1", founder_log)
        self.assertIn("created own P-256 key pair",
                      pathlib.Path("runtime/logs/server.log").read_text())
        self.assertIn("created own P-256 key pair",
                      pathlib.Path("runtime/logs/M1.log").read_text())
        for name in ("server", "M1"):
            self.assertTrue((program_dir(name) / certs.PRIVATE_KEY_FILE).exists())
        for log_file in pathlib.Path("runtime/logs").iterdir():
            self.assertNotIn("PRIVATE KEY", log_file.read_text())


if __name__ == "__main__":
    unittest.main()
