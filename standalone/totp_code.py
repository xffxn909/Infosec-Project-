"""Print the current 6-digit TOTP code for a user (default: admin).

Usage (from the standalone directory):
    python totp_code.py
    python totp_code.py admin
    python totp_code.py bob --uri   # also print the otpauth:// setup URI

The secret is read from secure_doc.db, which is where the app stores it.
"""

import sys
import time
import sqlite3
from pathlib import Path

import pyotp

DB_PATH = Path(__file__).resolve().parent / "secure_doc.db"


def main() -> int:
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    username = args[0] if args else "admin"
    show_uri = "--uri" in sys.argv[1:]

    if not DB_PATH.exists():
        print(f"[TOTP] Database not found at {DB_PATH}. Start app.py once first.")
        return 1

    row = sqlite3.connect(DB_PATH).execute(
        "SELECT totp_secret FROM users WHERE username = ?", (username,)
    ).fetchone()

    if not row:
        print(f"[TOTP] No user named '{username}'.")
        return 1
    if not row[0]:
        print(f"[TOTP] User '{username}' has no MFA secret configured.")
        return 1

    secret = row[0]
    totp = pyotp.TOTP(secret)
    remaining = 30 - int(time.time()) % 30

    print(f"User:    {username}")
    print(f"Code:    {totp.now()}   (valid for {remaining}s)")
    if show_uri:
        print(f"Secret:  {secret}")
        print(f"URI:     {totp.provisioning_uri(name=username, issuer_name='SecureDocSystem')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
