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
            shutil.copytree(
                STANDALONE_DIR, sdir,
                ignore=shutil.ignore_patterns(".venv", "__pycache__", "uploads", "backups", "pki", "secure_doc.db*"),
            )
            script = (
                "import re, sys, pyotp\n"
                "sys.path.insert(0, '.')\n"
                "import app as sa, database as sdb\n"
                "sa.bootstrap()\n"
                "u = sdb.get_user('admin')\n"
                "assert u is not None and u['must_change_password']\n"
                "totp = pyotp.TOTP(u['totp_secret']).now()\n"
                "c = sa.app.test_client()\n"
                "def csrf(path):\n"
                "    html = c.get(path).get_data(as_text=True)\n"
                "    m = re.search(r'name=\"csrf_token\" value=\"([^\"]+)\"', html)\n"
                "    assert m, html[:400]\n"
                "    return m.group(1)\n"
                "tok = csrf('/login')\n"
                "r = c.post('/login', data={'csrf_token': tok, 'username': 'admin', 'password': 'Admin@1234', 'totp': totp})\n"
                "assert r.status_code == 302 and '/profile' in r.headers['Location'], r.status_code\n"
                "tok = csrf('/profile')\n"
                "r = c.post('/profile', data={'csrf_token': tok, 'action': 'change_password', "
                "'current_password': 'Admin@1234', 'new_password': 'NewAdmin@12345', 'confirm_password': 'NewAdmin@12345'})\n"
                "assert r.status_code == 302 and '/dashboard' in r.headers['Location'], r.status_code\n"
                "r = c.get('/dashboard')\n"
                "assert r.status_code == 200 and b'Dashboard' in r.data\n"
                "assert all(c.get(p).status_code == 200 for p in ('/documents', '/audit', '/admin', '/risk', '/backup', '/users', '/profile'))\n"
            )
            script_path = os.path.join(sdir, "_smoke_test.py")
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script)
            res = subprocess.run(
                [sys.executable, "-X", "utf8", script_path],
                cwd=sdir,
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "PYTHONUTF8": "1"},
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
