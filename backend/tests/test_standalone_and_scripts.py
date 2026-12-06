"""Tests for standalone PKI/crypto utilities and verification scripts."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
STANDALONE_DIR = os.path.join(REPO_ROOT, "standalone")

for p in (SCRIPTS_DIR, STANDALONE_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import hash_verify  # noqa: E402
import cracking_demo  # noqa: E402
import pki_manager  # noqa: E402


class StandaloneAndScriptsTestCase(unittest.TestCase):
    """Verify scripts and standalone cryptographic primitives work cleanly."""

    def test_hash_verify_demo_and_sha256(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sample = os.path.join(tmpdir, "doc.txt")
            with open(sample, "wb") as f:
                f.write(b"InfoSec integrity check payload")
            digest = hash_verify.compute_sha256(sample)
            self.assertEqual(len(digest), 64)
            self.assertEqual(hash_verify.cmd_demo(sample), 0)

    def test_cracking_demo_runs(self):
        cracking_demo.demo_md5_cracking()
        cracking_demo.demo_argon2_security()

    def test_standalone_pki_sign_verify_and_crl(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            orig_pki_dir = pki_manager.PKI_DIR
            try:
                pki_manager.PKI_DIR = Path(tmpdir)
                root_key, root_cert = pki_manager.create_root_ca(bits=2048)
                int_key, int_cert = pki_manager.create_intermediate_ca(root_key, root_cert, bits=2048)
                user_key, user_cert = pki_manager.issue_user_cert("testuser", int_key, int_cert)

                doc = Path(tmpdir) / "contract.txt"
                doc.write_text("Standalone signed document")
                original_hash = pki_manager.sha256_file(doc)
                sig = pki_manager.sign_document(doc, user_key)

                self.assertTrue(pki_manager.verify_document(doc, sig, user_cert.public_key()))
                self.assertTrue(pki_manager.tamper_check(doc, original_hash))

                doc.write_text("Tampered!")
                self.assertFalse(pki_manager.verify_document(doc, sig, user_cert.public_key()))
                self.assertFalse(pki_manager.tamper_check(doc, original_hash))

                crl = pki_manager.build_crl(int_key, int_cert, [user_cert.serial_number])
                self.assertIsNotNone(crl.get_revoked_certificate_by_serial_number(user_cert.serial_number))
            finally:
                pki_manager.PKI_DIR = orig_pki_dir

    def test_standalone_flask_routes_smoke(self):
        """Ensure standalone app bootstraps on a fresh clone and serves all pages."""
        tmp = tempfile.mkdtemp()
        try:
            sdir = os.path.join(tmp, "standalone")
            shutil.copytree(STANDALONE_DIR, sdir)
            script = (
                "import sys, pyotp; sys.path.insert(0, '.'); "
                "import app as sa, database as sdb; "
                "sa.bootstrap(); "
                "u = sdb.get_user('admin'); "
                "assert u is not None; "
                "totp = pyotp.TOTP(u['totp_secret']).now(); "
                "c = sa.app.test_client(); "
                "assert c.get('/login').status_code == 200; "
                "r = c.post('/login', data={'username': 'admin', 'password': 'Admin@1234', 'totp': totp}, follow_redirects=True); "
                "assert r.status_code == 200 and b'Dashboard' in r.data; "
                "assert all(c.get(p).status_code == 200 for p in ('/documents', '/audit', '/admin', '/risk', '/backup'))"
            )
            res = subprocess.run(
                [sys.executable, "-c", script],
                cwd=sdir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
