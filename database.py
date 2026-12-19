"""
database.py
===========
SQLite-backed storage for users, documents, audit logs, MFA recovery codes,
and revoked certs.

Schema changes are applied idempotently on startup so existing databases
upgrade in place without losing data.
"""

import sqlite3
import datetime
from pathlib import Path

DB_PATH = Path("secure_doc.db")

ALLOWED_ROLES = ("admin", "manager", "staff")
ROLE_RANK = {"staff": 1, "manager": 2, "admin": 3}


def get_conn():
    conn = sqlite3.connect(str(DB_PATH), timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=15000")
    return conn


def _migrate(conn):
    """Add columns introduced after the initial schema, preserving data."""
    columns = {row["name"] for row in conn.execute("PRAGMA table_info(users)")}
    added_mfa_enabled = False
    migrations = [
        ("mfa_enabled", "INTEGER NOT NULL DEFAULT 0"),
        ("must_change_password", "INTEGER NOT NULL DEFAULT 0"),
        ("last_totp_counter", "INTEGER NOT NULL DEFAULT 0"),
    ]
    for name, ddl in migrations:
        if name not in columns:
            conn.execute(f"ALTER TABLE users ADD COLUMN {name} {ddl}")
            if name == "mfa_enabled":
                added_mfa_enabled = True
    # Users who already had a TOTP secret were using MFA before the flag existed.
    if added_mfa_enabled:
        conn.execute(
            "UPDATE users SET mfa_enabled=1 WHERE totp_secret IS NOT NULL AND totp_secret != ''"
        )


def init_db():
    with get_conn() as conn:
        conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            username    TEXT UNIQUE NOT NULL,
            password    TEXT NOT NULL,          -- Argon2 hash
            role        TEXT NOT NULL DEFAULT 'staff',  -- admin | manager | staff
            totp_secret TEXT,                   -- Pending or active TOTP secret (base32)
            mfa_enabled INTEGER NOT NULL DEFAULT 0,
            must_change_password INTEGER NOT NULL DEFAULT 0,
            last_totp_counter INTEGER NOT NULL DEFAULT 0,
            cert_serial TEXT,                   -- Their signing cert serial
            created_at  TEXT DEFAULT (datetime('now')),
            active      INTEGER DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS documents (
            id           INTEGER PRIMARY KEY AUTOINCREMENT,
            filename     TEXT NOT NULL,
            stored_name  TEXT NOT NULL UNIQUE,  -- UUID-based disk filename
            uploader     TEXT NOT NULL,
            sha256       TEXT NOT NULL,
            signed_by    TEXT,                  -- username who signed
            sig_valid    INTEGER DEFAULT 0,     -- 1 = verified good
            created_at   TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(uploader) REFERENCES users(username)
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            actor      TEXT NOT NULL,
            action     TEXT NOT NULL,
            target     TEXT,
            detail     TEXT,
            ip_address TEXT,
            timestamp  TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS revoked_certs (
            serial     TEXT PRIMARY KEY,
            revoked_by TEXT NOT NULL,
            reason     TEXT,
            revoked_at TEXT DEFAULT (datetime('now'))
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token      TEXT PRIMARY KEY,
            username   TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            FOREIGN KEY(username) REFERENCES users(username)
        );

        CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            username   TEXT NOT NULL,
            code_hash  TEXT NOT NULL,
            used       INTEGER NOT NULL DEFAULT 0,
            created_at TEXT DEFAULT (datetime('now')),
            FOREIGN KEY(username) REFERENCES users(username) ON DELETE CASCADE
        );
        """)
        _migrate(conn)
    print(f"[DB] Database initialized at {DB_PATH.resolve()}")


# ─── Users ────────────────────────────────────────────────────────────────────

def create_user(username: str, password_hash: str, role: str = "staff",
                totp_secret: str = None, cert_serial: str = None,
                must_change_password: bool = False, mfa_enabled: bool = False):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO users (username, password, role, totp_secret, mfa_enabled, "
            "must_change_password, cert_serial) VALUES (?,?,?,?,?,?,?)",
            (username, password_hash, role, totp_secret,
             1 if (mfa_enabled and totp_secret) else 0,
             1 if must_change_password else 0, cert_serial),
        )


def get_user(username: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=? AND active=1", (username,)).fetchone()
        return dict(row) if row else None


def get_user_any(username: str) -> dict | None:
    """Return a user even if deactivated (for administration views)."""
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()
        return dict(row) if row else None


def list_users() -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT username, role, active, mfa_enabled, must_change_password, created_at "
            "FROM users ORDER BY created_at ASC, username ASC"
        ).fetchall()
        return [dict(r) for r in rows]


def user_count(include_inactive: bool = False) -> int:
    with get_conn() as conn:
        if include_inactive:
            return conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return conn.execute("SELECT COUNT(*) FROM users WHERE active=1").fetchone()[0]


def set_user_active(username: str, active: bool):
    with get_conn() as conn:
        conn.execute("UPDATE users SET active=? WHERE username=?", (1 if active else 0, username))
        if not active:
            conn.execute("DELETE FROM sessions WHERE username=?", (username,))


def set_user_role(username: str, role: str):
    with get_conn() as conn:
        conn.execute("UPDATE users SET role=? WHERE username=?", (role, username))


def set_password(username: str, password_hash: str, must_change: bool = False):
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET password=?, must_change_password=? WHERE username=?",
            (password_hash, 1 if must_change else 0, username),
        )


def set_must_change_password(username: str, flag: bool):
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET must_change_password=? WHERE username=?",
            (1 if flag else 0, username),
        )


def update_user_cert(username: str, cert_serial: str):
    with get_conn() as conn:
        conn.execute("UPDATE users SET cert_serial=? WHERE username=?", (cert_serial, username))


# ─── MFA state ────────────────────────────────────────────────────────────────

def set_totp_secret(username: str, secret: str | None):
    with get_conn() as conn:
        conn.execute("UPDATE users SET totp_secret=? WHERE username=?", (secret, username))


def set_mfa_enabled(username: str, enabled: bool):
    with get_conn() as conn:
        conn.execute("UPDATE users SET mfa_enabled=? WHERE username=?",
                     (1 if enabled else 0, username))


def set_last_totp_counter(username: str, counter: int):
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET last_totp_counter=MAX(last_totp_counter, ?) WHERE username=?",
            (int(counter), username),
        )


def clear_mfa(username: str):
    with get_conn() as conn:
        conn.execute(
            "UPDATE users SET totp_secret=NULL, mfa_enabled=0, last_totp_counter=0 WHERE username=?",
            (username,),
        )
        conn.execute("DELETE FROM mfa_recovery_codes WHERE username=?", (username,))


def add_recovery_codes(username: str, code_hashes: list[str]):
    """Replace any existing recovery codes with a fresh set."""
    with get_conn() as conn:
        conn.execute("DELETE FROM mfa_recovery_codes WHERE username=?", (username,))
        conn.executemany(
            "INSERT INTO mfa_recovery_codes (username, code_hash) VALUES (?,?)",
            [(username, h) for h in code_hashes],
        )


def get_recovery_codes(username: str) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT id, code_hash, used FROM mfa_recovery_codes WHERE username=? ORDER BY id",
            (username,),
        ).fetchall()
        return [dict(r) for r in rows]


def mark_recovery_code_used(code_id: int):
    with get_conn() as conn:
        conn.execute("UPDATE mfa_recovery_codes SET used=1 WHERE id=?", (code_id,))


def unused_recovery_count(username: str) -> int:
    with get_conn() as conn:
        return conn.execute(
            "SELECT COUNT(*) FROM mfa_recovery_codes WHERE username=? AND used=0",
            (username,),
        ).fetchone()[0]


# ─── Documents ────────────────────────────────────────────────────────────────

def add_document(filename: str, stored_name: str, uploader: str, sha256: str):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO documents (filename, stored_name, uploader, sha256) VALUES (?,?,?,?)",
            (filename, stored_name, uploader, sha256),
        )


def get_document(stored_name: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute("SELECT * FROM documents WHERE stored_name=?", (stored_name,)).fetchone()
        return dict(row) if row else None


def list_documents(uploader: str = None) -> list[dict]:
    with get_conn() as conn:
        if uploader:
            rows = conn.execute(
                "SELECT * FROM documents WHERE uploader=? ORDER BY created_at DESC", (uploader,)
            ).fetchall()
        else:
            rows = conn.execute("SELECT * FROM documents ORDER BY created_at DESC").fetchall()
        return [dict(r) for r in rows]


def mark_signed(stored_name: str, signed_by: str, sig_valid: bool):
    with get_conn() as conn:
        conn.execute(
            "UPDATE documents SET signed_by=?, sig_valid=? WHERE stored_name=?",
            (signed_by, 1 if sig_valid else 0, stored_name),
        )


# ─── Audit Log ────────────────────────────────────────────────────────────────

def audit(actor: str, action: str, target: str = None, detail: str = None, ip: str = None):
    with get_conn() as conn:
        conn.execute(
            "INSERT INTO audit_log (actor, action, target, detail, ip_address) VALUES (?,?,?,?,?)",
            (actor, action, target, detail, ip),
        )


def get_audit_log(limit: int = 100) -> list[dict]:
    with get_conn() as conn:
        rows = conn.execute(
            "SELECT * FROM audit_log ORDER BY timestamp DESC, id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]


# ─── Revoked Certs ────────────────────────────────────────────────────────────

def revoke_cert(serial: str, revoked_by: str, reason: str = ""):
    with get_conn() as conn:
        conn.execute(
            "INSERT OR IGNORE INTO revoked_certs (serial, revoked_by, reason) VALUES (?,?,?)",
            (serial, revoked_by, reason),
        )


def is_cert_revoked(serial: str) -> bool:
    with get_conn() as conn:
        row = conn.execute("SELECT 1 FROM revoked_certs WHERE serial=?", (serial,)).fetchone()
        return row is not None


def revoked_serials() -> list[int]:
    """All revoked certificate serial numbers (ints) for CRL generation."""
    with get_conn() as conn:
        rows = conn.execute("SELECT serial FROM revoked_certs").fetchall()
        serials = []
        for row in rows:
            try:
                serials.append(int(row["serial"], 16))
            except (TypeError, ValueError):
                try:
                    serials.append(int(row["serial"]))
                except (TypeError, ValueError):
                    continue
        return serials


# ─── Sessions ─────────────────────────────────────────────────────────────────

def create_session(token: str, username: str, ttl_minutes: int = 60):
    expires = (
        datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(minutes=ttl_minutes)
    ).strftime("%Y-%m-%d %H:%M:%S")
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')")
        conn.execute(
            "INSERT OR REPLACE INTO sessions (token, username, expires_at) VALUES (?,?,?)",
            (token, username, expires),
        )


def get_session(token: str) -> dict | None:
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM sessions WHERE token=? AND expires_at > datetime('now')", (token,)
        ).fetchone()
        return dict(row) if row else None


def delete_session(token: str):
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE token=?", (token,))


def delete_user_sessions(username: str):
    """Revoke all active sessions for a user (used on reset/deactivation)."""
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE username=?", (username,))


def purge_expired_sessions():
    with get_conn() as conn:
        conn.execute("DELETE FROM sessions WHERE expires_at <= datetime('now')")


if __name__ == "__main__":
    init_db()
    print("[DB] Schema ready.")
