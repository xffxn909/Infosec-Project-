"""End-to-end API & security controls tests for the Enterprise Flask backend."""

import io
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

import pyotp
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

BACKEND_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if BACKEND_DIR not in sys.path:
    sys.path.insert(0, BACKEND_DIR)

from app import create_app, db, jwt_blocklist  # noqa: E402
from app.documents.crypto import is_certificate_revoked, verify_signature  # noqa: E402


class EnterpriseBackendTestCase(unittest.TestCase):
    """Test suite covering Auth, MFA, RBAC, Documents, Crypto, Audit, and Admin."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.tmpdir.name, "test.db")
        upload_dir = os.path.join(self.tmpdir.name, "uploads")
        keys_dir = os.path.join(self.tmpdir.name, "keys")

        jwt_blocklist.clear()
        self.app = create_app(
            {
                "TESTING": True,
                "SQLALCHEMY_DATABASE_URI": f"sqlite:///{db_path}",
                "UPLOAD_FOLDER": upload_dir,
                "KEYS_FOLDER": keys_dir,
                "JWT_SECRET_KEY": "test-jwt-secret-key-with-32-bytes-min",
                "SECRET_KEY": "test-flask-secret-key-with-32-bytes",
            }
        )
        self.client = self.app.test_client()
        self.upload_dir = upload_dir

    def tearDown(self):
        with self.app.app_context():
            db.session.remove()
            db.engine.dispose()
        self.tmpdir.cleanup()

    def _register_and_login(self, email, full_name, password, role="staff", admin_token=None):
        headers = {"Authorization": f"Bearer {admin_token}"} if admin_token else {}
        reg_resp = self.client.post(
            "/api/auth/register",
            json={
                "email": email,
                "full_name": full_name,
                "password": password,
                "role": role,
            },
            headers=headers,
        )
        login_resp = self.client.post(
            "/api/auth/login",
            json={"email": email, "password": password},
        )
        return reg_resp, login_resp

    def test_health_and_initial_setup_flow(self):
        health = self.client.get("/api/health")
        self.assertEqual(health.status_code, 200)
        self.assertEqual(health.get_json()["status"], "healthy")

        status = self.client.get("/api/auth/setup-status")
        self.assertEqual(status.status_code, 200)
        self.assertFalse(status.get_json()["initialized"])

        # First user becomes admin regardless of requested role
        reg_resp, login_resp = self._register_and_login(
            "admin@example.com", "Admin User", "StrongPass!123", role="staff"
        )
        self.assertEqual(reg_resp.status_code, 201)
        self.assertEqual(reg_resp.get_json()["user"]["role"], "admin")
        self.assertEqual(login_resp.status_code, 200)
        admin_token = login_resp.get_json()["access_token"]

        status_after = self.client.get("/api/auth/setup-status")
        self.assertTrue(status_after.get_json()["initialized"])

        # Unauthenticated registration must now fail
        anon_reg = self.client.post(
            "/api/auth/register",
            json={"email": "x@example.com", "full_name": "X", "password": "pw"},
        )
        self.assertEqual(anon_reg.status_code, 401)

        # Admin can create staff
        staff_reg, _ = self._register_and_login(
            "staff@example.com", "Staff User", "StaffPass!123", role="staff", admin_token=admin_token
        )
        self.assertEqual(staff_reg.status_code, 201)
        self.assertEqual(staff_reg.get_json()["user"]["role"], "staff")

    def test_deactivation_blocks_existing_session_and_admin_keeps_access(self):
        admin, login = self._register_and_login("admin@example.test", "Admin", "AdminTest!123")
        token = login.get_json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}
        own_id = admin.get_json()["user"]["id"]
        for update in ({"role": "staff"}, {"is_active": False}):
            response = self.client.put(f"/api/admin/users/{own_id}", json=update, headers=headers)
            self.assertEqual(response.status_code, 400)

        staff, login = self._register_and_login(
            "staff@example.test", "Staff", "StaffTest!123", admin_token=token
        )
        staff_id = staff.get_json()["user"]["id"]
        session = {"Authorization": "Bearer " + login.get_json()["access_token"]}
        self.assertEqual(self.client.get("/api/documents/", headers=session).status_code, 200)
        self.assertEqual(self.client.delete(f"/api/admin/users/{staff_id}", headers=headers).status_code, 200)
        self.assertEqual(self.client.get("/api/documents/", headers=session).status_code, 401)

        response = self.client.put(f"/api/admin/users/{staff_id}", headers=headers,
                                   json={"is_active": True})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(self.client.get("/api/documents/", headers=session).status_code, 401)
        fresh = self.client.post("/api/auth/login", json={
            "email": "staff@example.test", "password": "StaffTest!123"
        })
        new_session = {"Authorization": "Bearer " + fresh.get_json()["access_token"]}
        self.assertEqual(self.client.get("/api/documents/", headers=new_session).status_code, 200)

    def test_mfa_setup_verify_and_login_enforcement(self):
        _, login_resp = self._register_and_login(
            "mfa@example.com", "MFA User", "MfaPass!123"
        )
        token = login_resp.get_json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        setup_resp = self.client.post("/api/auth/mfa/setup", headers=headers)
        self.assertEqual(setup_resp.status_code, 200)
        setup_data = setup_resp.get_json()
        self.assertIn("secret", setup_data)
        self.assertIn("qr_code", setup_data)

        code = pyotp.TOTP(setup_data["secret"]).now()
        verify_resp = self.client.post(
            "/api/auth/mfa/verify",
            json={"totp_code": code},
            headers=headers,
        )
        self.assertEqual(verify_resp.status_code, 200)
        self.assertTrue(verify_resp.get_json()["user"]["mfa_enabled"])

        setup_again = self.client.post("/api/auth/mfa/setup", headers=headers)
        self.assertEqual(setup_again.status_code, 409)

        # Login without code must return 401 + mfa_required: True
        no_mfa_login = self.client.post(
            "/api/auth/login",
            json={"email": "mfa@example.com", "password": "MfaPass!123"},
        )
        self.assertEqual(no_mfa_login.status_code, 401)
        self.assertTrue(no_mfa_login.get_json().get("mfa_required"))

        # Login with valid TOTP succeeds
        with_mfa_login = self.client.post(
            "/api/auth/login",
            json={
                "email": "mfa@example.com",
                "password": "MfaPass!123",
                "totp_code": pyotp.TOTP(setup_data["secret"]).now(),
            },
        )
        self.assertEqual(with_mfa_login.status_code, 200)
        self.assertIn("access_token", with_mfa_login.get_json())

    def test_logout_revokes_token_across_workers(self):
        _, login_resp = self._register_and_login(
            "logout@example.com", "Logout User", "Pass!1234"
        )
        token = login_resp.get_json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        self.assertEqual(self.client.get("/api/auth/me", headers=headers).status_code, 200)
        self.assertEqual(self.client.post("/api/auth/logout", headers=headers).status_code, 200)

        # Simulate another Gunicorn worker with empty in-memory blocklist
        jwt_blocklist.clear()
        me_after = self.client.get("/api/auth/me", headers=headers)
        self.assertEqual(me_after.status_code, 401)

    def test_document_upload_sign_verify_tamper_and_rbac(self):
        _, admin_login = self._register_and_login(
            "admin@example.com", "Admin", "AdminPass!123", role="admin"
        )
        admin_token = admin_login.get_json()["access_token"]

        _, manager_login = self._register_and_login(
            "manager@example.com", "Manager", "ManagerPass!123", role="manager", admin_token=admin_token
        )
        manager_token = manager_login.get_json()["access_token"]

        _, staff_login = self._register_and_login(
            "staff@example.com", "Staff", "StaffPass!123", role="staff", admin_token=admin_token
        )
        staff_token = staff_login.get_json()["access_token"]

        staff_headers = {"Authorization": f"Bearer {staff_token}"}
        manager_headers = {"Authorization": f"Bearer {manager_token}"}
        admin_headers = {"Authorization": f"Bearer {admin_token}"}

        # Staff uploads document
        upload_resp = self.client.post(
            "/api/documents/upload",
            data={
                "title": "Contract Alpha",
                "description": "Confidential agreement",
                "file": (io.BytesIO(b"Original contract payload"), "contract.txt"),
            },
            content_type="multipart/form-data",
            headers=staff_headers,
        )
        self.assertEqual(upload_resp.status_code, 201)
        doc = upload_resp.get_json()["document"]
        doc_id = doc["id"]
        self.assertEqual(doc["uploader_name"], "Staff")

        # List without trailing slash works without 308
        list_resp = self.client.get("/api/documents", headers=staff_headers)
        self.assertEqual(list_resp.status_code, 200)
        self.assertEqual(len(list_resp.get_json()["documents"]), 1)

        # A hash match alone must not mark an unsigned draft as verified.
        self.client.post(f"/api/documents/{doc_id}/verify", headers=staff_headers)
        detail = self.client.get(f"/api/documents/{doc_id}", headers=staff_headers)
        self.assertEqual(detail.get_json()["document"]["status"], "draft")

        # Staff signs document
        sign_resp = self.client.post(f"/api/documents/{doc_id}/sign", headers=staff_headers)
        self.assertEqual(sign_resp.status_code, 200)

        # Verify succeeds
        verify_resp = self.client.post(f"/api/documents/{doc_id}/verify", headers=staff_headers)
        self.assertEqual(verify_resp.status_code, 200)
        verification = verify_resp.get_json()["verification"]
        self.assertTrue(verification["hash_valid"])
        self.assertTrue(verification["overall_valid"])
        self.assertTrue(verification["signatures"][0]["valid"])

        # Download succeeds
        dl_resp = self.client.get(f"/api/documents/{doc_id}/download", headers=staff_headers)
        self.assertEqual(dl_resp.status_code, 200)
        self.assertEqual(dl_resp.data, b"Original contract payload")
        dl_resp.close()

        # Tamper file on disk
        from app.models import Document
        with self.app.app_context():
            db_doc = db.session.get(Document, doc_id)
            stored_path = os.path.join(self.upload_dir, db_doc.filename)
        with open(stored_path, "wb") as f:
            f.write(b"TAMPERED PAYLOAD")

        # Verify & Download detect tampering
        tamper_verify = self.client.post(f"/api/documents/{doc_id}/verify", headers=staff_headers)
        self.assertEqual(tamper_verify.status_code, 200)
        self.assertFalse(tamper_verify.get_json()["verification"]["hash_valid"])
        self.assertFalse(tamper_verify.get_json()["verification"]["overall_valid"])

        detail = self.client.get(f"/api/documents/{doc_id}", headers=staff_headers)
        self.assertNotEqual(detail.get_json()["document"]["status"], "verified")
        tamper_dl = self.client.get(f"/api/documents/{doc_id}/download", headers=staff_headers)
        self.assertEqual(tamper_dl.status_code, 500)

        # RBAC: staff cannot access audit or admin stats or delete
        self.assertEqual(self.client.get("/api/audit", headers=staff_headers).status_code, 403)
        self.assertEqual(self.client.get("/api/admin/stats", headers=staff_headers).status_code, 403)
        self.assertEqual(self.client.delete(f"/api/documents/{doc_id}", headers=staff_headers).status_code, 403)

        # Manager can view stats and audit logs, but not export CSV or manage users
        stats_resp = self.client.get("/api/admin/stats", headers=manager_headers)
        self.assertEqual(stats_resp.status_code, 200)
        self.assertEqual(stats_resp.get_json()["documents"]["total"], 1)
        self.assertEqual(self.client.get("/api/audit?resource_type=document", headers=manager_headers).status_code, 200)
        self.assertEqual(self.client.get("/api/audit/export", headers=manager_headers).status_code, 403)
        self.assertEqual(self.client.get("/api/admin/users", headers=manager_headers).status_code, 403)

        # Admin can export CSV and soft-delete document
        csv_resp = self.client.get("/api/audit/export", headers=admin_headers)
        self.assertEqual(csv_resp.status_code, 200)
        self.assertIn("integrity_failure", csv_resp.data.decode("utf-8"))

        del_resp = self.client.delete(f"/api/documents/{doc_id}", headers=admin_headers)
        self.assertEqual(del_resp.status_code, 200)

    def test_initial_registration_is_serialized(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier

        ready = Barrier(2)

        def register(i):
            with self.app.test_client() as client:
                ready.wait(timeout=5)
                return client.post("/api/auth/register", json={
                    "email": f"owner{i}@example.com", "password": "Bootstrap!123",
                    "full_name": f"Owner {i}",
                }).status_code

        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(register, [1, 2])), [201, 401])

    def test_x509_cert_and_crl_revocation_check(self):
        """Verify X.509 cert extraction and CRL revocation detection."""
        ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        user_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.now(timezone.utc)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
        user_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test User")])

        user_cert = (
            x509.CertificateBuilder()
            .subject_name(user_name)
            .issuer_name(ca_name)
            .public_key(user_key.public_key())
            .serial_number(99999)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .sign(ca_key, hashes.SHA256())
        )
        cert_pem = user_cert.public_bytes(serialization.Encoding.PEM)

        crl_dir = os.path.join(self.tmpdir.name, "crl")
        os.makedirs(crl_dir, exist_ok=True)
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(99999)
            .revocation_date(now)
            .build()
        )
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_name)
            .last_update(now - timedelta(minutes=5))
            .next_update(now + timedelta(days=7))
            .add_revoked_certificate(revoked)
            .sign(ca_key, hashes.SHA256())
        )
        with open(os.path.join(crl_dir, "test.crl.pem"), "wb") as f:
            f.write(crl.public_bytes(serialization.Encoding.PEM))

        with self.assertRaisesRegex(ValueError, "No valid CRL"):
            is_certificate_revoked(cert_pem, crl_dir)

        issuer = (
            x509.CertificateBuilder()
            .subject_name(ca_name).issuer_name(ca_name)
            .public_key(ca_key.public_key()).serial_number(1)
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .sign(ca_key, hashes.SHA256())
        )
        ca_dir = os.path.join(self.tmpdir.name, "intermediate-ca")
        os.makedirs(ca_dir)
        with open(os.path.join(ca_dir, "intermediate_ca_cert.pem"), "wb") as f:
            f.write(issuer.public_bytes(serialization.Encoding.PEM))
        self.assertTrue(is_certificate_revoked(cert_pem, crl_dir))

        expired = (
            x509.CertificateBuilder().subject_name(user_name).issuer_name(ca_name)
            .public_key(user_key.public_key()).serial_number(123)
            .not_valid_before(now - timedelta(days=3))
            .not_valid_after(now - timedelta(days=1))
            .sign(ca_key, hashes.SHA256())
        )
        with self.assertRaisesRegex(ValueError, "validity period"):
            is_certificate_revoked(expired.public_bytes(serialization.Encoding.PEM), crl_dir)

        for days in (1, -1):
            clean = (
                x509.CertificateRevocationListBuilder().issuer_name(ca_name)
                .last_update(now - timedelta(days=2))
                .next_update(now + timedelta(days=days))
                .sign(ca_key, hashes.SHA256())
            )
            with open(os.path.join(crl_dir, "test.crl.pem"), "wb") as f:
                f.write(clean.public_bytes(serialization.Encoding.PEM))
            if days > 0:
                self.assertFalse(is_certificate_revoked(cert_pem, crl_dir))
            else:
                with self.assertRaisesRegex(ValueError, "not current"):
                    is_certificate_revoked(cert_pem, crl_dir)

        # Also verify verify_signature accepts X.509 cert PEM
        sample_file = os.path.join(self.tmpdir.name, "sample.txt")
        with open(sample_file, "wb") as f:
            f.write(b"hello")
        from app.documents.crypto import sign_document
        user_priv_pem = user_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        sig = sign_document(sample_file, user_priv_pem)
        self.assertTrue(verify_signature(sample_file, sig, cert_pem))


if __name__ == "__main__":
    unittest.main()
