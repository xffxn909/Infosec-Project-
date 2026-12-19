# Standalone Secure Document Management System

**Original Author:** Syed Muhammad Ali Hassan (549075)  
**Refactored & Integrated by:** Team InfoSec

A self-contained, single-machine lightweight version of the Secure Document Management & E-Signature System.  
Runs directly with Python and SQLite — no Docker, PostgreSQL, or Node.js required.

## Directory Structure

```
standalone/
├── app.py                  # Flask web server (routes, auth helpers, lifecycle)
├── auth.py                 # Argon2id password hashing, TOTP MFA, recovery codes, RBAC, sessions
├── database.py             # SQLite data access layer (users, documents, audit logs, MFA codes)
├── document_service.py     # Document upload, SHA-256 fingerprinting, ECDSA signing & verification
├── backup_service.py       # WAL-safe backup archives & SLA restore testing
├── pki_manager.py          # Cryptographic operations, CA hierarchy, cert issuance & CRL
├── risk_assessment.py      # NIST SP 800-30 risk calculator, matrices & report generator
├── create_user.py          # Interactive CLI tool for manual user creation & cert enrollment
├── totp_code.py            # Helper that prints the current TOTP code for a local user
├── requirements.txt        # Lightweight dependencies (Flask, cryptography, argon2-cffi, pyotp)
├── templates/              # Structured Jinja2 HTML templates
│   ├── base.html           # Unified base layout, responsive CSS, and navbar
│   ├── login.html          # Sign-in form (password + TOTP / recovery code)
│   ├── dashboard.html      # Metrics overview (total, signed, alerts) & recent docs
│   ├── documents.html      # Upload form, download, sign/verify actions
│   ├── verify.html         # Cryptographic verification & tamper check report
│   ├── audit.html          # System audit log viewer (managers/admins)
│   ├── users.html          # User management (admins manage all, managers manage staff)
│   ├── profile.html        # Password change, MFA setup/disable, recovery code regeneration
│   ├── mfa_setup.html      # QR code + manual setup key + verification step
│   ├── recovery_codes.html # One-time display of MFA recovery codes
│   ├── admin.html          # Certificate revocation & hash comparison demo
│   ├── backups.html        # On-demand backup creation & timed restore drills
│   └── risk.html           # NIST SP 800-30 register, treatment plans & policy viewer
├── pki/                    # CA certificates and CRL (private keys excluded from git)
├── uploads/                # Isolated document storage (.gitkeep)
└── risk_reports/           # Generated assessment reports (.gitkeep)
```

## Quick Start

```bash
# 1. Navigate to standalone directory and install dependencies
cd standalone
pip install -r requirements.txt

# 2. Run cryptographic PKI self-test
python pki_manager.py

# 3. Generate NIST SP 800-30 risk assessment report
python risk_assessment.py

# 4. Verify backup & restore SLA drill
python backup_service.py

# 5. Start the web application
python app.py
```

Then visit **http://127.0.0.1:5000** in your browser.
Default Admin Credentials: `admin` / `Admin@1234` — you are **required to change this password at first login** before any other page is accessible.

## Security Controls Implemented

| Control | Mechanism | Implementation File |
|---|---|---|
| **Confidentiality** | Argon2id memory-hard password hashing, TOTP MFA with replay protection and single-use recovery codes, RBAC (Staff / Manager / Admin), CSRF tokens on all state-changing requests | `auth.py`, `app.py`, `templates/login.html` |
| **Account Lifecycle** | Admin + manager user creation (managers create/manage staff only), forced password change for new/reset accounts, self-service password policy, account activation/deactivation, admin MFA reset | `app.py`, `auth.py`, `templates/users.html`, `templates/profile.html` |
| **Integrity** | SHA-256 cryptographic hashing, ECDSA digital signing over the file digest (Prehashed), tamper detection, audit trails | `document_service.py`, `pki_manager.py`, `database.py` |
| **Availability** | WAL-safe SQLite backup archives (including uploads and PKI), timed restore drills (RTO < 1 hr SLA target), login/rate limiting | `backup_service.py`, `auth.py` |
| **Cryptography** | Two-tier PKI hierarchy (Root CA → Intermediate CA → User Certificates), CRL revocation (cumulative serial list) | `pki_manager.py` |
| **Risk Management** | NIST SP 800-30 Rev. 1 Asset Register, Threat-Vuln Matrix, Risk Register, 5×5 Heat Maps | `risk_assessment.py` |

> **Note (Windows):** if the console shows encoding errors on `→`/emoji output, run with `python -X utf8 app.py` or set `PYTHONUTF8=1`. The modules attempt to reconfigure stdout/stderr to UTF-8 on import.
