"""End-to-end tests for standalone user management, MFA, CSRF and backup fixes."""

import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
STANDALONE_DIR = os.path.join(REPO_ROOT, "standalone")

FEATURE_SCRIPT = r"""
import html
import io
import re
import sys
import time
import zipfile
from pathlib import Path

sys.path.insert(0, ".")
import pyotp
import app as sa
import database as db

sa.bootstrap()
admin_secret = db.get_user("admin")["totp_secret"]
assert db.get_user("admin")["must_change_password"] == 1
assert db.get_user("admin")["mfa_enabled"] == 1


class Client:
    def __init__(self):
        self.c = sa.app.test_client()

    def csrf(self, path):
        html = self.c.get(path).get_data(as_text=True)
        m = re.search(r'name="csrf_token" value="([^"]+)"', html)
        assert m, f"no CSRF token on {path}: {html[:300]}"
        return m.group(1)

    def post(self, path, data=None, **kw):
        return self.c.post(path, data=data or {}, **kw)

    def login(self, username, password, totp=None):
        tok = self.csrf("/login")
        data = {"csrf_token": tok, "username": username, "password": password}
        if totp:
            data["totp"] = totp
        return self.post("/login", data)

    def logout(self):
        tok = self.csrf("/dashboard")
        return self.post("/logout", {"csrf_token": tok})


# --- CSRF blocks state-changing POSTs without a token -----------------------
anon = Client()
r = anon.post("/login", {"username": "admin", "password": "Admin@1234", "totp": pyotp.TOTP(admin_secret).now()})
assert r.status_code in (302, 400), r.status_code
r = anon.c.get("/dashboard")
assert r.status_code == 302 and "/login" in r.headers["Location"]

# --- Admin login, forced password change, MFA replay protection ------------
admin = Client()
# A deliberately bad first TOTP must be rejected.
r = admin.login("admin", "Admin@1234", "000000")
assert "Invalid MFA code" in r.get_data(as_text=True)
admin_code = pyotp.TOTP(admin_secret).at(time.time() + 30)
r = admin.login("admin", "Admin@1234", admin_code)
assert r.status_code == 302 and "/profile" in r.headers["Location"], r.status_code

tok = admin.csrf("/profile")
r = admin.post("/profile", {
    "csrf_token": tok, "action": "change_password",
    "current_password": "Admin@1234", "new_password": "short",
    "confirm_password": "short",
}, follow_redirects=True)
assert "Password must contain" in r.get_data(as_text=True)

tok = admin.csrf("/profile")
r = admin.post("/profile", {
    "csrf_token": tok, "action": "change_password",
    "current_password": "Admin@1234", "new_password": "AdminNew@12345",
    "confirm_password": "AdminNew@12345",
})
assert r.status_code == 302 and "/dashboard" in r.headers["Location"]
assert "Dashboard" in admin.c.get("/dashboard").get_data(as_text=True)

# --- Admin creates manager and another staff user ---------------------------
tok = admin.csrf("/users")
r = admin.post("/users", {
    "csrf_token": tok, "action": "create_user",
    "username": "mgr", "password": "TempPass@123", "role": "manager",
}, follow_redirects=True)
assert "User 'mgr' created" in html.unescape(r.get_data(as_text=True))
mgr_row = db.get_user("mgr")
assert mgr_row["role"] == "manager" and mgr_row["must_change_password"] == 1
assert (Path("pki") / "users" / "mgr" / "signing.crt").exists()

tok = admin.csrf("/users")
r = admin.post("/users", {
    "csrf_token": tok, "action": "create_user",
    "username": "carol", "password": "CarolTemp@123", "role": "staff",
}, follow_redirects=True)
assert db.get_user("carol")["role"] == "staff"

# --- Manager can create staff but not admin/manager or touch admins --------
manager = Client()
r = manager.login("mgr", "TempPass@123")
assert r.status_code == 302 and "/profile" in r.headers["Location"]
tok = manager.csrf("/profile")
r = manager.post("/profile", {
    "csrf_token": tok, "action": "change_password",
    "current_password": "TempPass@123", "new_password": "Manager@12345",
    "confirm_password": "Manager@12345",
})
assert r.status_code == 302 and "/dashboard" in r.headers["Location"]

tok = manager.csrf("/users")
r = manager.post("/users", {
    "csrf_token": tok, "action": "create_user",
    "username": "bob", "password": "BobTemp@123", "role": "staff",
}, follow_redirects=True)
assert "User 'bob' created" in html.unescape(r.get_data(as_text=True))
assert db.get_user("bob")["role"] == "staff"

tok = manager.csrf("/users")
r = manager.post("/users", {
    "csrf_token": tok, "action": "create_user",
    "username": "evil", "password": "EvilPass@123", "role": "admin",
}, follow_redirects=True)
assert "Managers can only create staff accounts" in r.get_data(as_text=True)
assert db.get_user_any("evil") is None

tok = manager.csrf("/users")
r = manager.post("/users", {
    "csrf_token": tok, "action": "set_active", "username": "admin", "active": "0",
}, follow_redirects=True)
assert "cannot modify that account" in r.get_data(as_text=True)
assert db.get_user("admin")["active"] == 1

# Manager resets bob's temporary password (staff only) -> must change again
tok = manager.csrf("/users")
r = manager.post("/users", {
    "csrf_token": tok, "action": "reset_password",
    "username": "bob", "password": "BobTemp@456",
}, follow_redirects=True)
assert "Temporary password set for 'bob'" in html.unescape(r.get_data(as_text=True))
assert db.get_user("bob")["must_change_password"] == 1

# --- Bob logs in, changes password, uploads/signs/verifies/downloads -------
bob = Client()
assert "Sign In" in bob.login("bob", "BobTemp@123").get_data(as_text=True)
r = bob.login("bob", "BobTemp@456")
assert r.status_code == 302 and "/profile" in r.headers["Location"]
tok = bob.csrf("/profile")
r = bob.post("/profile", {
    "csrf_token": tok, "action": "change_password",
    "current_password": "BobTemp@456", "new_password": "BobSecure@123",
    "confirm_password": "BobSecure@123",
})
assert r.status_code == 302 and "/dashboard" in r.headers["Location"]

tok = bob.csrf("/documents")
r = bob.post("/upload", {
    "csrf_token": tok,
    "file": (io.BytesIO(b"hello contract v1"), "contract.txt"),
}, content_type="multipart/form-data", follow_redirects=True)
assert "Uploaded" in r.get_data(as_text=True)
doc = db.list_documents("bob")[0]
assert doc["filename"] == "contract.txt"

tok = bob.csrf("/documents")
r = bob.post("/upload", {
    "csrf_token": tok,
    "file": (io.BytesIO(b"MZ bad"), "malware.exe"),
}, content_type="multipart/form-data", follow_redirects=True)
assert "File type not allowed" in r.get_data(as_text=True)
assert len(db.list_documents("bob")) == 1

r = bob.c.get(f"/download/{doc['stored_name']}")
assert r.status_code == 200 and r.data == b"hello contract v1"

tok = bob.csrf("/documents")
r = bob.post(f"/sign/{doc['stored_name']}", {"csrf_token": tok}, follow_redirects=True)
assert "Document signed" in r.get_data(as_text=True)
assert db.get_document(doc["stored_name"])["signed_by"] == "bob"

r = bob.c.get(f"/verify/{doc['stored_name']}")
assert r.status_code == 200 and "VALID" in r.get_data(as_text=True)

# --- MFA enrollment, replay protection, recovery codes ----------------------
tok = bob.csrf("/profile")
r = bob.post("/mfa/start", {"csrf_token": tok})
assert r.status_code == 200
bob_secret = db.get_user("bob")["totp_secret"]
assert bob_secret
enable_code = pyotp.TOTP(bob_secret).now()
r = bob.post("/mfa/enable", {"csrf_token": tok, "code": enable_code})
assert r.status_code == 200
codes = re.findall(r"<li>([A-F0-9]{5}-[A-F0-9]{5})</li>", r.get_data(as_text=True))
assert len(codes) == 8, codes
assert db.get_user("bob")["mfa_enabled"] == 1

bob.logout()
# Reusing the enable-time TOTP must fail (replay protection).
r = bob.login("bob", "BobSecure@123", enable_code)
assert "Invalid MFA code" in r.get_data(as_text=True)
# Next time step succeeds.
next_code = pyotp.TOTP(bob_secret).at(time.time() + 30)
r = bob.login("bob", "BobSecure@123", next_code)
assert r.status_code == 302 and "/dashboard" in r.headers["Location"], r.status_code

bob.logout()
r = bob.login("bob", "BobSecure@123", codes[0])
assert r.status_code == 302 and "/dashboard" in r.headers["Location"], r.status_code
bob.logout()
r = bob.login("bob", "BobSecure@123", codes[0])
assert "Invalid MFA code" in r.get_data(as_text=True)

# --- Admin resets bob's MFA; bob can log in with password only --------------
tok = admin.csrf("/users")
r = admin.post("/users", {
    "csrf_token": tok, "action": "reset_mfa", "username": "bob",
}, follow_redirects=True)
assert "MFA reset for 'bob'" in html.unescape(r.get_data(as_text=True))
assert db.get_user("bob")["mfa_enabled"] == 0
r = bob.login("bob", "BobSecure@123")
assert r.status_code == 302 and "/dashboard" in r.headers["Location"]

# --- Backup is WAL-safe and includes uploads + PKI ---------------------------
tok = admin.csrf("/backup")
r = admin.post("/backup", {"csrf_token": tok, "action": "create"}, follow_redirects=True)
assert "Backup created" in r.get_data(as_text=True)
archives = sorted(Path("backups").glob("backup_*.zip"))
assert archives
with zipfile.ZipFile(archives[-1]) as zf:
    names = zf.namelist()
    assert "secure_doc.db" in names
    assert any(n.startswith("uploads/") for n in names)
    assert any(n.startswith("pki/") for n in names)

tok = admin.csrf("/backup")
r = admin.post("/backup", {
    "csrf_token": tok, "action": "restore", "archive": archives[-1].name,
}, follow_redirects=True)
assert "Restored in" in r.get_data(as_text=True)

# --- CRL accumulates all revocations ----------------------------------------
from cryptography import x509

for user in ("bob", "carol"):
    tok = admin.csrf("/admin")
    r = admin.post("/admin", {
        "csrf_token": tok, "action": "revoke_cert", "target_user": user,
    }, follow_redirects=True)
    assert "revoked" in r.get_data(as_text=True)

bob_serial = x509.load_pem_x509_certificate(
    (Path("pki") / "users" / "bob" / "signing.crt").read_bytes()
).serial_number
carol_serial = x509.load_pem_x509_certificate(
    (Path("pki") / "users" / "carol" / "signing.crt").read_bytes()
).serial_number
crl = x509.load_pem_x509_crl((Path("pki") / "crl.pem").read_bytes())
revoked = {r.serial_number for r in crl}
assert bob_serial in revoked and carol_serial in revoked, revoked

# Revoked user can no longer sign new documents.
tok = bob.csrf("/documents")
r = bob.post("/upload", {
    "csrf_token": tok,
    "file": (io.BytesIO(b"second doc"), "second.txt"),
}, content_type="multipart/form-data", follow_redirects=True)
doc2 = [d for d in db.list_documents("bob") if d["filename"] == "second.txt"][0]
tok = bob.csrf("/documents")
r = bob.post(f"/sign/{doc2['stored_name']}", {"csrf_token": tok}, follow_redirects=True)
assert "has been revoked" in r.get_data(as_text=True)

# --- Login rate limiting -----------------------------------------------------
rl = Client()
blocked = False
for i in range(7):
    page = rl.c.get("/login", environ_base={"REMOTE_ADDR": "10.9.9.9"}).get_data(as_text=True)
    m = re.search(r'name="csrf_token" value="([^"]+)"', page)
    r = rl.c.post(
        "/login",
        data={"csrf_token": m.group(1), "username": "ghost", "password": "x"},
        environ_base={"REMOTE_ADDR": "10.9.9.9"},
    )
    if "Too many login attempts" in r.get_data(as_text=True):
        blocked = True
        break
assert blocked

print("STANDALONE_FEATURE_TESTS_OK")
"""


class StandaloneFeatureTests(unittest.TestCase):
    def test_user_management_mfa_csrf_backup_and_crl(self):
        tmp = tempfile.mkdtemp()
        try:
            sdir = os.path.join(tmp, "standalone")
            shutil.copytree(
                STANDALONE_DIR, sdir,
                ignore=shutil.ignore_patterns(
                    ".venv", "__pycache__", "uploads", "backups", "pki", "secure_doc.db*"
                ),
            )
            script_path = os.path.join(sdir, "_feature_test.py")
            with open(script_path, "w", encoding="utf-8") as f:
                f.write(textwrap.dedent(FEATURE_SCRIPT))
            res = subprocess.run(
                [sys.executable, "-X", "utf8", script_path],
                cwd=sdir,
                capture_output=True,
                text=True,
                check=False,
                env={**os.environ, "PYTHONUTF8": "1"},
                timeout=180,
            )
            self.assertEqual(res.returncode, 0, msg=res.stdout + "\n" + res.stderr)
            self.assertIn("STANDALONE_FEATURE_TESTS_OK", res.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
