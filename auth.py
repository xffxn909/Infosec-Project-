"""
auth.py
=======
Module 1 – Authentication & Authorization
  - Argon2id password hashing (via pki_manager)
  - Password strength policy and self-service / administrative password changes
  - TOTP MFA with replay protection, recovery codes, and cryptographic verification
  - Role-based access control (admin, manager, staff)
  - Session token management
  - Rate limiting (in-memory, against DoS / brute-force)
"""

import os
import re
import time
import secrets
import datetime
from collections import defaultdict
from functools import wraps

try:
    import pyotp
    TOTP_AVAILABLE = True
except ImportError:
    TOTP_AVAILABLE = False
    print("[Auth] WARNING: pyotp not installed – MFA disabled. Run: pip install pyotp")

from database import (
    get_user, get_user_any, create_session, get_session, delete_session, audit,
    set_password, set_totp_secret, set_mfa_enabled, set_last_totp_counter,
    clear_mfa, add_recovery_codes, get_recovery_codes, mark_recovery_code_used,
    unused_recovery_count, delete_user_sessions,
)
from pki_manager import verify_password, hash_password

# ─────────────────────────────────────────────────────────────────────────────
# Rate Limiter  (in-memory; in production use Redis)
# ─────────────────────────────────────────────────────────────────────────────

_attempts: dict[str, list[float]] = defaultdict(list)
_MAX_ATTEMPTS = 5
_WINDOW_SECONDS = 300   # 5 minutes


def _record_attempt(key: str):
    now = time.time()
    _attempts[key] = [t for t in _attempts[key] if now - t < _WINDOW_SECONDS]
    _attempts[key].append(now)


def _reset_attempts(key: str):
    _attempts.pop(key, None)


def _is_rate_limited(key: str) -> bool:
    now = time.time()
    recent = [t for t in _attempts[key] if now - t < _WINDOW_SECONDS]
    return len(recent) >= _MAX_ATTEMPTS


# ─────────────────────────────────────────────────────────────────────────────
# Password Policy & Changes
# ─────────────────────────────────────────────────────────────────────────────

PASSWORD_MIN_LENGTH = 10
PASSWORD_MAX_LENGTH = 128


def password_policy_errors(password: str) -> list[str]:
    """Return human-readable policy violations (empty list means acceptable)."""
    errors = []
    if len(password) < PASSWORD_MIN_LENGTH:
        errors.append(f"at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > PASSWORD_MAX_LENGTH:
        errors.append(f"at most {PASSWORD_MAX_LENGTH} characters")
    if not re.search(r"[a-z]", password):
        errors.append("a lowercase letter")
    if not re.search(r"[A-Z]", password):
        errors.append("an uppercase letter")
    if not re.search(r"\d", password):
        errors.append("a digit")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("a symbol")
    return errors


def change_password(username: str, current_password: str, new_password: str) -> None:
    """Self-service password change. Raises AuthError on failure."""
    user = get_user(username)
    if not user:
        raise AuthError("User not found.")
    if not verify_password(user["password"], current_password):
        raise AuthError("Current password is incorrect.")
    if verify_password(user["password"], new_password):
        raise AuthError("New password must differ from the current password.")
    errors = password_policy_errors(new_password)
    if errors:
        raise AuthError("Password must contain " + ", ".join(errors) + ".")
    set_password(username, hash_password(new_password), must_change=False)


def reset_password(username: str, new_password: str, must_change: bool = True) -> None:
    """Administrative password reset. The user must change it on next login."""
    user = get_user_any(username)
    if not user:
        raise AuthError("User not found.")
    errors = password_policy_errors(new_password)
    if errors:
        raise AuthError("Password must contain " + ", ".join(errors) + ".")
    set_password(username, hash_password(new_password), must_change=must_change)
    delete_user_sessions(username)


# ─────────────────────────────────────────────────────────────────────────────
# MFA – TOTP + Recovery Codes
# ─────────────────────────────────────────────────────────────────────────────

RECOVERY_CODE_COUNT = 8


def generate_totp_secret() -> str:
    """Generate a base32 TOTP secret for a new user."""
    if not TOTP_AVAILABLE:
        return ""
    return pyotp.random_base32()


def get_totp_uri(secret: str, username: str) -> str:
    """Return an otpauth:// URI (scan with Authenticator app)."""
    if not TOTP_AVAILABLE:
        return ""
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name="SecureDocSystem")


def get_current_totp(secret: str) -> str:
    """Generate the current live 6-digit TOTP code (for testing / demo)."""
    if not TOTP_AVAILABLE or not secret:
        return ""
    return pyotp.TOTP(secret).now()


def _match_totp_counter(secret: str, code: str, window: int = 1) -> int | None:
    """Return the time-step counter matching ``code``, or None.

    Verifies a ±window (default ±1 step / ±30s) tolerance for clock drift and
    returns the exact counter used so callers can reject replays.
    """
    if not TOTP_AVAILABLE or not secret or not code:
        return None
    code = re.sub(r"\s+", "", code)
    if not re.fullmatch(r"\d{6}", code):
        return None
    totp = pyotp.TOTP(secret)
    now_counter = int(time.time()) // 30
    for counter in range(now_counter - window, now_counter + window + 1):
        if secrets.compare_digest(totp.at(counter * 30), code):
            return counter
    return None


def verify_totp(secret: str, code: str) -> bool:
    """Stateless TOTP check (no replay protection). Prefer verify_mfa_code."""
    return _match_totp_counter(secret, code) is not None


def _normalise_recovery_code(code: str) -> str:
    return re.sub(r"[^A-Za-z0-9]", "", code or "").upper()


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Generate single-use recovery codes, formatted XXXXX-XXXXX."""
    codes = []
    for _ in range(count):
        raw = secrets.token_hex(5).upper()  # 10 hex chars = 40 bits
        codes.append(f"{raw[:5]}-{raw[5:]}")
    return codes


def enable_mfa(username: str, code: str) -> list[str]:
    """Verify the pending TOTP secret and activate MFA.

    Returns plaintext recovery codes which must be shown to the user once.
    """
    user = get_user(username)
    if not user:
        raise AuthError("User not found.")
    if user.get("mfa_enabled"):
        raise AuthError("MFA is already enabled.")
    secret = user.get("totp_secret")
    if not secret:
        raise AuthError("Start MFA setup first.")
    counter = _match_totp_counter(secret, code)
    if counter is None:
        raise AuthError("Invalid authenticator code.")
    set_last_totp_counter(username, counter)
    set_mfa_enabled(username, True)
    codes = generate_recovery_codes()
    add_recovery_codes(username, [hash_password(_normalise_recovery_code(c)) for c in codes])
    return codes


def verify_mfa_code(user: dict, code: str) -> tuple[bool, str]:
    """Verify a login/second-factor code.

    Accepts either a 6-digit TOTP code (with replay protection) or a single-use
    recovery code. Consumes the code / time-step on success.

    Returns:
        (ok, method) where method is "totp", "recovery", or "" on failure.
    """
    code = (code or "").strip()
    if not code:
        return False, ""

    username = user["username"]

    # Recovery codes look like XXXXX-XXXXX (or 10 alphanumerics).
    normalised = _normalise_recovery_code(code)
    if len(normalised) >= 8 and not re.fullmatch(r"\d{6}", code):
        for row in get_recovery_codes(username):
            if row["used"]:
                continue
            if verify_password(row["code_hash"], normalised):
                mark_recovery_code_used(row["id"])
                return True, "recovery"

    counter = _match_totp_counter(user.get("totp_secret") or "", code)
    if counter is not None:
        last_counter = int(user.get("last_totp_counter") or 0)
        if counter <= last_counter:
            return False, ""  # Replayed / already-used time step
        set_last_totp_counter(username, counter)
        return True, "totp"

    return False, ""


def disable_mfa(username: str, password: str, code: str) -> None:
    """Disable MFA after re-verifying the password and a current factor."""
    user = get_user(username)
    if not user:
        raise AuthError("User not found.")
    if not user.get("mfa_enabled"):
        raise AuthError("MFA is not enabled.")
    if not verify_password(user["password"], password):
        raise AuthError("Password is incorrect.")
    ok, _ = verify_mfa_code(user, code)
    if not ok:
        raise AuthError("Invalid authenticator or recovery code.")
    clear_mfa(username)


def regenerate_recovery_codes(username: str, password: str) -> list[str]:
    """Replace all unused recovery codes after re-verifying the password."""
    user = get_user(username)
    if not user:
        raise AuthError("User not found.")
    if not user.get("mfa_enabled"):
        raise AuthError("MFA is not enabled.")
    if not verify_password(user["password"], password):
        raise AuthError("Password is incorrect.")
    codes = generate_recovery_codes()
    add_recovery_codes(username, [hash_password(_normalise_recovery_code(c)) for c in codes])
    return codes


def mfa_recovery_remaining(username: str) -> int:
    return unused_recovery_count(username)


def admin_reset_mfa(username: str) -> None:
    """Administrative MFA reset (e.g. lost device). Clears secret + codes."""
    user = get_user_any(username)
    if not user:
        raise AuthError("User not found.")
    clear_mfa(username)


# ─────────────────────────────────────────────────────────────────────────────
# Login / Logout
# ─────────────────────────────────────────────────────────────────────────────

class AuthError(Exception):
    pass


def login(username: str, password: str, totp_code: str = None,
          ip: str = "127.0.0.1") -> str:
    """
    Authenticate a user. Returns a session token.
    Raises AuthError on failure.
    """
    ip_key = f"ip:{ip}"
    user_key = f"user:{username.lower()}"
    if _is_rate_limited(ip_key) or _is_rate_limited(user_key):
        raise AuthError("Too many login attempts. Try again in 5 minutes.")

    user = get_user(username)
    if not user:
        _record_attempt(ip_key)
        _record_attempt(user_key)
        audit("SYSTEM", "LOGIN_FAIL", username, "User not found", ip)
        raise AuthError("Invalid credentials.")

    if not verify_password(user["password"], password):
        _record_attempt(ip_key)
        _record_attempt(user_key)
        audit("SYSTEM", "LOGIN_FAIL", username, "Bad password", ip)
        raise AuthError("Invalid credentials.")

    # MFA check
    if user.get("mfa_enabled"):
        if not totp_code:
            raise AuthError("MFA code required. Enter your authenticator or recovery code.")
        ok, method = verify_mfa_code(user, totp_code)
        if not ok:
            _record_attempt(ip_key)
            _record_attempt(user_key)
            audit("SYSTEM", "LOGIN_FAIL", username, "Bad MFA code", ip)
            raise AuthError("Invalid MFA code.")
        audit(username, f"MFA_{method.upper()}", ip=ip)

    _reset_attempts(ip_key)
    _reset_attempts(user_key)
    token = secrets.token_urlsafe(32)
    create_session(token, username)
    audit(username, "LOGIN_OK", ip=ip)
    return token


def logout(token: str):
    session = get_session(token)
    if session:
        audit(session["username"], "LOGOUT")
        delete_session(token)


def get_current_user(token: str) -> dict | None:
    """Return the user dict for a valid session, else None."""
    session = get_session(token)
    if not session:
        return None
    return get_user(session["username"])


# ─────────────────────────────────────────────────────────────────────────────
# Role-Based Access Control
# ─────────────────────────────────────────────────────────────────────────────

ROLE_HIERARCHY = {"admin": 3, "manager": 2, "staff": 1}


def has_permission(user: dict, min_role: str) -> bool:
    user_level = ROLE_HIERARCHY.get(user.get("role", "staff"), 0)
    required_level = ROLE_HIERARCHY.get(min_role, 99)
    return user_level >= required_level


def require_role(min_role: str):
    """Decorator for functions that accept user dict as first arg."""
    def decorator(fn):
        @wraps(fn)
        def wrapper(user, *args, **kwargs):
            if not has_permission(user, min_role):
                raise AuthError(f"Role '{min_role}' or higher required.")
            return fn(user, *args, **kwargs)
        return wrapper
    return decorator


# ─────────────────────────────────────────────────────────────────────────────
# Self-test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    from database import init_db, create_user

    init_db()

    secret = generate_totp_secret()
    pw_hash = hash_password("Test@1234")
    try:
        create_user("bob", pw_hash, role="manager", totp_secret=secret)
        print("[Auth] Created user 'bob' (manager)")
    except Exception as e:
        print(f"[Auth] User may already exist: {e}")

    print(f"[Auth] TOTP URI: {get_totp_uri(secret, 'bob')}")

    try:
        token = login("bob", "Test@1234", ip="192.168.1.1")
        print(f"[Auth] Login OK, token: {token[:20]}…")

        user = get_current_user(token)
        print(f"[Auth] Session user: {user['username']} / {user['role']}")

        @require_role("admin")
        def admin_only_action(user):
            print("[Auth] Admin action executed!")

        try:
            admin_only_action(user)
        except AuthError as e:
            print(f"[Auth] RBAC blocked (expected): {e}")

        logout(token)
        print("[Auth] Logged out. Session invalidated.")
    except AuthError as e:
        print(f"[Auth] Login error: {e}")
