"""
app.py
======
Flask Web Application – Secure Document Management & E-Signature System
Ties together all modules:
  - PKI / crypto (pki_manager.py)
  - Auth + RBAC + MFA + recovery codes (auth.py)
  - User administration for admins and managers (database.py)
  - Document upload / download / sign / verify (document_service.py)
  - Backup & availability (backup_service.py)
  - Risk assessment report (risk_assessment.py)
  - Audit log viewer

Run:
    python app.py
    # or from project root: python standalone/app.py

Then open http://127.0.0.1:5000
Default admin credentials: admin / Admin@1234 (must be changed at first login)
"""

import os
import re
import sys
import io
import base64
import secrets
import tempfile
import contextlib
from datetime import timedelta
from pathlib import Path
from functools import wraps

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

# Avoid cp1252 console crashes on Windows.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from flask import (
    Flask, request, redirect, url_for, session,
    render_template, flash, send_from_directory, abort,
)

import database as db
import auth as auth_mod
import document_service as doc_svc
import backup_service as backup_svc
import risk_assessment as risk_mod
from pki_manager import (
    create_root_ca, create_intermediate_ca,
    issue_user_cert, build_crl, demo_hash_comparison,
    hash_password, verify_password, PKI_DIR,
)
from database import get_user_any

DEFAULT_ADMIN_PASSWORD = "Admin@1234"
ALLOWED_EXTENSIONS = {"pdf", "docx", "txt", "png", "jpg", "jpeg"}
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")

app = Flask(__name__, template_folder=str(BASE_DIR / "templates"))
app.secret_key = os.environ.get("SECUREDOC_SECRET_KEY") or os.urandom(32)
app.config.update(
    MAX_CONTENT_LENGTH=16 * 1024 * 1024,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("SECUREDOC_COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=1),
)

UPLOAD_DIR = BASE_DIR / "uploads"
UPLOAD_DIR.mkdir(exist_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
# CSRF protection & security headers
# ─────────────────────────────────────────────────────────────────────────────

def csrf_token() -> str:
    token = session.get("_csrf")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf"] = token
    return token


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


@app.before_request
def csrf_protect():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        expected = session.get("_csrf")
        supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token")
        if not expected or not supplied or not secrets.compare_digest(expected, supplied):
            abort(400, description="Invalid or missing CSRF token.")


@app.after_request
def add_security_headers(response):
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    response.headers.setdefault(
        "Content-Security-Policy",
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
        "form-action 'self'; frame-ancestors 'none'",
    )
    return response


@app.errorhandler(400)
def handle_bad_request(err):
    if "CSRF" in (err.description or ""):
        flash("Your form session expired. Please try again.", "danger")
        return redirect(request.referrer or url_for("login_page"))
    return err.get_response()


@app.errorhandler(413)
def handle_too_large(err):
    flash("File too large. Maximum size is 16 MB.", "danger")
    return redirect(url_for("documents_page"))


# ─────────────────────────────────────────────────────────────────────────────
# Bootstrap
# ─────────────────────────────────────────────────────────────────────────────

def _issue_user_certificate(username: str) -> bool:
    """Issue a per-user signing certificate if the intermediate CA is present."""
    int_key_path = PKI_DIR / "intermediate_ca.key"
    int_cert_path = PKI_DIR / "intermediate_ca.crt"
    try:
        from pki_manager import load_private_key, load_cert
        int_key = load_private_key(int_key_path)
        int_cert = load_cert(int_cert_path)
        issue_user_cert(username, int_key, int_cert)
        db.update_user_cert(username, username + "-cert")
        return True
    except Exception as exc:
        print(f"[PKI] Could not issue certificate for '{username}': {exc}")
        return False


def bootstrap():
    """Create DB, PKI hierarchy, and default admin on first run."""
    db.init_db()

    root_key_path = PKI_DIR / "root_ca.key"
    root_cert_path = PKI_DIR / "root_ca.crt"
    int_key_path = PKI_DIR / "intermediate_ca.key"
    int_cert_path = PKI_DIR / "intermediate_ca.crt"

    if not (
        root_cert_path.exists()
        and root_key_path.exists()
        and int_cert_path.exists()
        and int_key_path.exists()
    ):
        print("[Bootstrap] Building PKI hierarchy…")
        root_key, root_cert = create_root_ca()
        int_key, int_cert = create_intermediate_ca(root_key, root_cert)
    else:
        from pki_manager import load_private_key, load_cert
        int_key = load_private_key(int_key_path)
        int_cert = load_cert(int_cert_path)

    admin = get_user_any("admin")
    if not admin:
        pw_hash = hash_password(DEFAULT_ADMIN_PASSWORD)
        totp_secret = auth_mod.generate_totp_secret()
        db.create_user(
            "admin", pw_hash, role="admin", totp_secret=totp_secret,
            must_change_password=True, mfa_enabled=True,
        )
        _issue_user_certificate("admin")
        print(f"[Bootstrap] Admin created. TOTP URI: {auth_mod.get_totp_uri(totp_secret, 'admin')}")
        print(f"[Bootstrap] Temporary password: {DEFAULT_ADMIN_PASSWORD} — you must change it at first login")
    else:
        # If an existing admin is still using the bootstrap password, force a change.
        if verify_password(admin["password"], DEFAULT_ADMIN_PASSWORD) and not admin.get("must_change_password"):
            db.set_must_change_password("admin", True)
            print("[Bootstrap] Admin still uses the default password — change required at next login")

    return int_key, int_cert


# ─────────────────────────────────────────────────────────────────────────────
# Auth helpers
# ─────────────────────────────────────────────────────────────────────────────

def get_current_user():
    token = session.get("token")
    if not token:
        return None
    return auth_mod.get_current_user(token)


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = get_current_user()
        if not user:
            session.pop("token", None)
            flash("Please log in.", "warning")
            return redirect(url_for("login_page"))
        if user.get("must_change_password") and request.endpoint not in {"profile_page", "logout"}:
            flash("You must change your password before continuing.", "warning")
            return redirect(url_for("profile_page"))
        return fn(*args, **kwargs)
    return wrapper


def role_required(min_role):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            user = get_current_user()
            if not user:
                session.pop("token", None)
                flash("Please log in.", "warning")
                return redirect(url_for("login_page"))
            if user.get("must_change_password"):
                flash("You must change your password before continuing.", "warning")
                return redirect(url_for("profile_page"))
            if not auth_mod.has_permission(user, min_role):
                flash(f"You need the '{min_role}' role for that page.", "danger")
                return redirect(url_for("dashboard"))
            return fn(*args, **kwargs)
        return wrapper
    return decorator


def _qr_data_uri(text: str) -> str | None:
    """Render a QR code as an inline PNG data URI, or None if unavailable."""
    try:
        import qrcode
        img = qrcode.make(text)
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")
    except Exception:
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Routes – auth
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/")
def index():
    user = get_current_user()
    if user:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login_page"))


@app.route("/login", methods=["GET", "POST"])
def login_page():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        totp = request.form.get("totp", "").strip() or None
        ip = request.remote_addr
        try:
            token = auth_mod.login(username, password, totp_code=totp, ip=ip)
            session.clear()  # prevent session fixation; clear old CSRF token too
            session["token"] = token
            session.permanent = True
            user = auth_mod.get_current_user(token)
            flash(f"Welcome, {username}!", "success")
            if user and user.get("must_change_password"):
                flash("Please choose a new password before continuing.", "warning")
                return redirect(url_for("profile_page"))
            return redirect(url_for("dashboard"))
        except auth_mod.AuthError as e:
            flash(str(e), "danger")

    return render_template("login.html", title="Login", user=None)


@app.route("/logout", methods=["POST"])
def logout():
    token = session.get("token")
    if token:
        auth_mod.logout(token)
    session.clear()
    flash("Signed out.", "info")
    return redirect(url_for("login_page"))


# ─────────────────────────────────────────────────────────────────────────────
# Routes – dashboard & documents
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required
def dashboard():
    user = get_current_user()
    docs = doc_svc.list_docs(user["username"], user["role"])
    total = len(docs)
    signed = sum(1 for d in docs if d.get("signed_by"))
    tampered_count = 0
    for d in docs:
        fp = UPLOAD_DIR / d["stored_name"]
        if fp.exists():
            from pki_manager import tamper_check
            if not tamper_check(fp, d["sha256"]):
                tampered_count += 1

    return render_template(
        "dashboard.html",
        title="Dashboard",
        user=user,
        total=total,
        signed=signed,
        tampered=tampered_count,
        docs=docs,
    )


@app.route("/documents")
@login_required
def documents_page():
    user = get_current_user()
    docs = doc_svc.list_docs(user["username"], user["role"])
    return render_template(
        "documents.html",
        title="Documents",
        user=user,
        docs=docs,
    )


def _get_accessible_doc(stored_name: str, user: dict) -> dict | None:
    """Fetch a document if it exists and the user may access it."""
    doc = db.get_document(stored_name)
    if not doc:
        return None
    if user["role"] == "staff" and doc["uploader"] != user["username"]:
        return None
    return doc


@app.route("/upload", methods=["POST"])
@login_required
def upload_doc():
    user = get_current_user()
    if "file" not in request.files or request.files["file"].filename == "":
        flash("No file selected.", "danger")
        return redirect(url_for("documents_page"))

    f = request.files["file"]
    original_name = Path(f.filename).name  # strip any client-supplied directories
    ext = Path(original_name).suffix.lower().lstrip(".")
    if ext not in ALLOWED_EXTENSIONS:
        flash("File type not allowed. Permitted: pdf, docx, txt, png, jpg, jpeg.", "danger")
        return redirect(url_for("documents_page"))

    with tempfile.NamedTemporaryFile(delete=False, suffix="." + ext) as tmp:
        f.save(tmp.name)
        tmp_path = Path(tmp.name)

    try:
        if tmp_path.stat().st_size == 0:
            flash("File is empty.", "danger")
            return redirect(url_for("documents_page"))
        if tmp_path.stat().st_size > app.config["MAX_CONTENT_LENGTH"]:
            flash("File too large. Maximum size is 16 MB.", "danger")
            return redirect(url_for("documents_page"))
        doc = doc_svc.upload_document(
            tmp_path, uploader=user["username"], ip=request.remote_addr,
            original_name=original_name,
        )
        flash(f"Uploaded '{original_name}' — SHA-256: {doc['sha256'][:32]}…", "success")
    finally:
        tmp_path.unlink(missing_ok=True)
    return redirect(url_for("documents_page"))


@app.route("/sign/<stored_name>", methods=["POST"])
@login_required
def sign_doc(stored_name):
    user = get_current_user()
    doc = _get_accessible_doc(stored_name, user)
    if not doc:
        flash("Document not found or access denied.", "danger")
        return redirect(url_for("documents_page"))
    if doc.get("signed_by"):
        flash("Document has already been signed.", "info")
        return redirect(url_for("documents_page"))
    try:
        doc_svc.sign_doc(stored_name, signer_username=user["username"], ip=request.remote_addr)
        flash("Document signed with your ECDSA key. ✅", "success")
    except (FileNotFoundError, PermissionError, ValueError) as e:
        flash(str(e), "danger")
    return redirect(url_for("documents_page"))


@app.route("/verify/<stored_name>")
@login_required
def verify_doc(stored_name):
    user = get_current_user()
    if not _get_accessible_doc(stored_name, user):
        flash("Document not found or access denied.", "danger")
        return redirect(url_for("documents_page"))
    try:
        result = doc_svc.verify_doc(stored_name, verifier=user["username"], ip=request.remote_addr)
    except ValueError as e:
        flash(str(e), "danger")
        return redirect(url_for("documents_page"))

    return render_template(
        "verify.html",
        title="Verification",
        user=user,
        result=result,
    )


@app.route("/download/<stored_name>")
@login_required
def download_doc(stored_name):
    user = get_current_user()
    doc = _get_accessible_doc(stored_name, user)
    if not doc:
        flash("Document not found or access denied.", "danger")
        return redirect(url_for("documents_page"))
    path = UPLOAD_DIR / stored_name
    if not path.exists():
        flash("File not found on server.", "danger")
        return redirect(url_for("documents_page"))
    db.audit(user["username"], "DOWNLOAD", target=stored_name, ip=request.remote_addr)
    return send_from_directory(
        str(UPLOAD_DIR), stored_name, as_attachment=True, download_name=doc["filename"],
    )


@app.route("/audit")
@login_required
def audit_page():
    user = get_current_user()
    if not auth_mod.has_permission(user, "manager"):
        flash("Managers and admins only.", "danger")
        return redirect(url_for("dashboard"))
    logs = db.get_audit_log(200)
    return render_template(
        "audit.html",
        title="Audit Log",
        user=user,
        logs=logs,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Routes – user management (managers create staff; admins manage all)
# ─────────────────────────────────────────────────────────────────────────────

def _manageable(actor: dict, target: dict) -> bool:
    """Managers may only act on staff accounts; admins on anyone except self."""
    if target["username"] == actor["username"]:
        return False
    if actor["role"] == "admin":
        return True
    return actor["role"] == "manager" and target["role"] == "staff"


@app.route("/users", methods=["GET", "POST"])
@role_required("manager")
def users_page():
    actor = get_current_user()
    is_admin = actor["role"] == "admin"

    if request.method == "POST":
        action = request.form.get("action")

        if action == "create_user":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            role = request.form.get("role", "staff")
            if not is_admin and role != "staff":
                flash("Managers can only create staff accounts.", "danger")
            elif role not in db.ALLOWED_ROLES:
                flash("Invalid role.", "danger")
            elif not USERNAME_RE.match(username):
                flash("Username must be 3–32 characters: letters, digits, dot, dash, underscore.", "danger")
            elif get_user_any(username):
                flash(f"User '{username}' already exists.", "danger")
            else:
                errors = auth_mod.password_policy_errors(password)
                if errors:
                    flash("Password must contain " + ", ".join(errors) + ".", "danger")
                else:
                    db.create_user(
                        username, hash_password(password), role=role,
                        must_change_password=True,
                    )
                    _issue_user_certificate(username)
                    db.audit(actor["username"], "CREATE_USER", target=username,
                             detail=f"role={role}", ip=request.remote_addr)
                    flash(
                        f"User '{username}' created with a temporary password. "
                        "They must change it at first login.",
                        "success",
                    )

        elif action == "set_active":
            target_name = request.form.get("username", "")
            make_active = request.form.get("active") == "1"
            target = get_user_any(target_name)
            if target and _manageable(actor, target):
                db.set_user_active(target_name, make_active)
                db.audit(actor["username"], "ACTIVATE_USER" if make_active else "DEACTIVATE_USER",
                         target=target_name, ip=request.remote_addr)
                flash(f"User '{target_name}' {'activated' if make_active else 'deactivated'}.", "success")
            else:
                flash("You cannot modify that account.", "danger")

        elif action == "set_role":
            target_name = request.form.get("username", "")
            new_role = request.form.get("role", "")
            target = get_user_any(target_name)
            if not is_admin:
                flash("Only admins can change roles.", "danger")
            elif target and _manageable(actor, target) and new_role in db.ALLOWED_ROLES:
                db.set_user_role(target_name, new_role)
                db.audit(actor["username"], "CHANGE_ROLE", target=target_name,
                         detail=f"{target['role']} -> {new_role}", ip=request.remote_addr)
                flash(f"Role for '{target_name}' changed to {new_role}.", "success")
            else:
                flash("Invalid role change.", "danger")

        elif action == "reset_password":
            target_name = request.form.get("username", "")
            temp_password = request.form.get("password", "")
            target = get_user_any(target_name)
            if target and _manageable(actor, target):
                try:
                    auth_mod.reset_password(target_name, temp_password, must_change=True)
                    db.audit(actor["username"], "RESET_PASSWORD", target=target_name,
                             ip=request.remote_addr)
                    flash(
                        f"Temporary password set for '{target_name}'. "
                        "Their sessions were revoked and they must change it at next login.",
                        "success",
                    )
                except auth_mod.AuthError as e:
                    flash(str(e), "danger")
            else:
                flash("You cannot reset that account's password.", "danger")

        elif action == "reset_mfa":
            target_name = request.form.get("username", "")
            target = get_user_any(target_name)
            if target and _manageable(actor, target):
                try:
                    auth_mod.admin_reset_mfa(target_name)
                    db.audit(actor["username"], "RESET_MFA", target=target_name,
                             ip=request.remote_addr)
                    flash(f"MFA reset for '{target_name}'. They can re-enroll from their profile.", "success")
                except auth_mod.AuthError as e:
                    flash(str(e), "danger")
            else:
                flash("You cannot reset MFA for that account.", "danger")

    users = db.list_users()
    return render_template(
        "users.html",
        title="Users",
        user=actor,
        users=users,
        is_admin=is_admin,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Routes – profile, password change, MFA management
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile_page():
    user = get_current_user()
    if request.method == "POST":
        action = request.form.get("action")
        if action == "change_password":
            current = request.form.get("current_password", "")
            new = request.form.get("new_password", "")
            confirm = request.form.get("confirm_password", "")
            if new != confirm:
                flash("New password and confirmation do not match.", "danger")
            else:
                try:
                    auth_mod.change_password(user["username"], current, new)
                    db.audit(user["username"], "PASSWORD_CHANGED", ip=request.remote_addr)
                    flash("Password changed successfully.", "success")
                    return redirect(url_for("dashboard"))
                except auth_mod.AuthError as e:
                    flash(str(e), "danger")
        return redirect(url_for("profile_page"))

    return render_template(
        "profile.html",
        title="Profile",
        user=user,
        mfa_enabled=bool(user.get("mfa_enabled")),
        recovery_remaining=auth_mod.mfa_recovery_remaining(user["username"]),
    )


@app.route("/mfa/start", methods=["POST"])
@login_required
def mfa_start():
    user = get_current_user()
    if user.get("mfa_enabled"):
        flash("MFA is already enabled. Disable it first to re-enroll.", "info")
        return redirect(url_for("profile_page"))
    secret = auth_mod.generate_totp_secret()
    if not secret:
        flash("MFA is unavailable: pyotp is not installed.", "danger")
        return redirect(url_for("profile_page"))
    db.set_totp_secret(user["username"], secret)
    db.audit(user["username"], "MFA_SETUP_STARTED", ip=request.remote_addr)
    uri = auth_mod.get_totp_uri(secret, user["username"])
    return render_template(
        "mfa_setup.html",
        title="Set Up MFA",
        user=user,
        secret=secret,
        otpauth_uri=uri,
        qr_data_uri=_qr_data_uri(uri),
    )


def _render_setup_error(user, secret, message):
    uri = auth_mod.get_totp_uri(secret, user["username"])
    flash(message, "danger")
    return render_template(
        "mfa_setup.html",
        title="Set Up MFA",
        user=user,
        secret=secret,
        otpauth_uri=uri,
        qr_data_uri=_qr_data_uri(uri),
    )


@app.route("/mfa/enable", methods=["POST"])
@login_required
def mfa_enable():
    user = get_current_user()
    code = request.form.get("code", "").strip()
    try:
        codes = auth_mod.enable_mfa(user["username"], code)
    except auth_mod.AuthError as e:
        pending = get_user_any(user["username"]).get("totp_secret")
        if pending and not user.get("mfa_enabled"):
            return _render_setup_error(user, pending, str(e))
        flash(str(e), "danger")
        return redirect(url_for("profile_page"))
    db.audit(user["username"], "MFA_ENABLED", ip=request.remote_addr)
    return render_template(
        "recovery_codes.html",
        title="Recovery Codes",
        user=user,
        codes=codes,
    )


@app.route("/mfa/disable", methods=["POST"])
@login_required
def mfa_disable():
    user = get_current_user()
    password = request.form.get("password", "")
    code = request.form.get("code", "").strip()
    try:
        auth_mod.disable_mfa(user["username"], password, code)
        db.audit(user["username"], "MFA_DISABLED", ip=request.remote_addr)
        flash("MFA disabled. You can re-enable it any time from your profile.", "warning")
    except auth_mod.AuthError as e:
        flash(str(e), "danger")
    return redirect(url_for("profile_page"))


@app.route("/mfa/recovery/regenerate", methods=["POST"])
@login_required
def mfa_regenerate_recovery():
    user = get_current_user()
    password = request.form.get("password", "")
    try:
        codes = auth_mod.regenerate_recovery_codes(user["username"], password)
    except auth_mod.AuthError as e:
        flash(str(e), "danger")
        return redirect(url_for("profile_page"))
    db.audit(user["username"], "MFA_RECOVERY_REGENERATED", ip=request.remote_addr)
    return render_template(
        "recovery_codes.html",
        title="Recovery Codes",
        user=user,
        codes=codes,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Routes – admin panel, backups, risk
# ─────────────────────────────────────────────────────────────────────────────

@app.route("/admin", methods=["GET", "POST"])
@role_required("admin")
def admin_page():
    user = get_current_user()
    int_key_path = PKI_DIR / "intermediate_ca.key"
    int_cert_path = PKI_DIR / "intermediate_ca.crt"

    if request.method == "POST":
        action = request.form.get("action")
        if action == "revoke_cert":
            target_user = request.form.get("target_user", "").strip()
            if target_user:
                cert_path = PKI_DIR / "users" / target_user / "signing.crt"
                if cert_path.exists():
                    from pki_manager import load_cert, load_private_key
                    cert = load_cert(cert_path)
                    int_key = load_private_key(int_key_path)
                    int_cert_obj = load_cert(int_cert_path)
                    db.revoke_cert(hex(cert.serial_number), revoked_by=user["username"])
                    # Rebuild the CRL with every revoked serial so earlier
                    # revocations are not silently dropped.
                    build_crl(int_key, int_cert_obj, db.revoked_serials())
                    flash(f"Certificate for '{target_user}' revoked and CRL updated.", "warning")
                    db.audit(user["username"], "REVOKE_CERT", target=target_user, ip=request.remote_addr)
                else:
                    flash("Certificate not found.", "danger")

        elif action == "hash_demo":
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                demo_hash_comparison()
            flash(buf.getvalue(), "info")

    return render_template(
        "admin.html",
        title="Admin",
        user=user,
    )


@app.route("/backup", methods=["GET", "POST"])
@role_required("admin")
def backup_page():
    user = get_current_user()
    restore_time = None

    if request.method == "POST":
        action = request.form.get("action")
        if action == "create":
            archive = backup_svc.create_backup(actor=user["username"])
            flash(f"Backup created: {archive.name}", "success")
        elif action == "restore":
            archive_name = request.form.get("archive", "")
            if not backup_svc.ARCHIVE_RE.match(archive_name):
                flash("Invalid backup archive name.", "danger")
            else:
                archive_path = backup_svc.BACKUP_DIR / archive_name
                if not archive_path.exists():
                    flash("Backup archive not found.", "danger")
                else:
                    restore_time = backup_svc.restore_backup(archive_path, actor=user["username"])
                    db.audit(user["username"], "RESTORE_COMPLETED", target=archive_name,
                             ip=request.remote_addr)
                    flash(
                        f"Restored in {restore_time:.2f}s  "
                        f"{'✅ Within SLA' if restore_time < 3600 else '❌ SLA Breached'}",
                        "success",
                    )

    backups = backup_svc.list_backups()
    return render_template(
        "backups.html",
        title="Backups",
        user=user,
        backups=backups,
        restore_time=restore_time,
    )


@app.route("/risk")
@role_required("admin")
def risk_page():
    user = get_current_user()
    scored = risk_mod.compute_scores(risk_mod.RISK_REGISTER)

    return render_template(
        "risk.html",
        title="Risk Assessment",
        user=user,
        assets=risk_mod.ASSET_REGISTER,
        risks=scored,
        key_policy=risk_mod.PRIVATE_KEY_POLICY,
        backup_policy=risk_mod.BACKUP_RECOVERY_POLICY,
    )


@app.route("/risk/report")
@role_required("admin")
def risk_report_download():
    report_path = risk_mod.generate_report()
    return send_from_directory(
        str(report_path.parent),
        report_path.name,
        as_attachment=True,
        mimetype="text/plain",
    )


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    os.chdir(BASE_DIR)   # ensure relative paths work
    bootstrap()
    print("\n[App] Starting SecureDoc on http://127.0.0.1:5000")
    print("[App] Login: admin / Admin@1234 (password change required at first login)")
    app.run(debug=False, host="127.0.0.1", port=5000)
