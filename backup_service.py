"""
backup_service.py
=================
Module 1 – Availability Controls
  - Consistent SQLite backups using the SQLite online backup API (WAL-safe)
  - Uploads and PKI material included in timestamped archives
  - Timed restore test with strict archive-name validation
  - Firewall / rate-limit helpers (Windows netsh commands)
"""

import os
<<<<<<< Updated upstream:backup_service.py
=======
import re
import sys
>>>>>>> Stashed changes:standalone/backup_service.py
import time
import shutil
import sqlite3
import zipfile
import tempfile
import datetime
import subprocess
from pathlib import Path

from database import audit

BACKUP_DIR = Path("backups")
BACKUP_DIR.mkdir(exist_ok=True)

<<<<<<< Updated upstream:backup_service.py
DB_PATH = Path("secure_doc.db")
UPLOAD_DIR = Path("uploads")
=======
DB_PATH = BASE_DIR / "secure_doc.db"
UPLOAD_DIR = BASE_DIR / "uploads"
PKI_DIR = BASE_DIR / "pki"

ARCHIVE_RE = re.compile(r"^backup_\d{8}_\d{6}\.zip$")
>>>>>>> Stashed changes:standalone/backup_service.py


# ─────────────────────────────────────────────────────────────────────────────
# Backup
# ─────────────────────────────────────────────────────────────────────────────

def _snapshot_db(dest: Path) -> bool:
    """Write a transactionally consistent copy of the live DB to ``dest``.

    Uses the SQLite online backup API so pages still sitting in the -wal file
    are included, unlike a plain file copy.
    """
    if not DB_PATH.exists():
        return False
    src = sqlite3.connect(str(DB_PATH), timeout=15)
    dst = sqlite3.connect(str(dest))
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()
    return True


def create_backup(actor: str = "SYSTEM") -> Path:
    """Back up the database, uploads, and PKI into a timestamped zip archive."""
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    archive_path = BACKUP_DIR / f"backup_{ts}.zip"

    with tempfile.TemporaryDirectory() as tmp:
        snapshot = Path(tmp) / DB_PATH.name
        has_db = _snapshot_db(snapshot)

        with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_DEFLATED) as zf:
            if has_db:
                zf.write(snapshot, DB_PATH.name)

            if UPLOAD_DIR.exists():
                for f in UPLOAD_DIR.rglob("*"):
                    if f.is_file():
                        zf.write(f, "uploads/" + f.relative_to(UPLOAD_DIR).as_posix())

            if PKI_DIR.exists():
                for f in PKI_DIR.rglob("*"):
                    if f.is_file():
                        zf.write(f, "pki/" + f.relative_to(PKI_DIR).as_posix())

    size_kb = archive_path.stat().st_size // 1024
    audit(actor, "BACKUP_CREATED", target=str(archive_path),
          detail=f"Size: {size_kb} KB")
    print(f"[Backup] Created: {archive_path} ({size_kb} KB)")
    return archive_path


def list_backups() -> list[Path]:
    return sorted(
        (p for p in BACKUP_DIR.glob("backup_*.zip") if ARCHIVE_RE.match(p.name)),
        reverse=True,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Restore
# ─────────────────────────────────────────────────────────────────────────────

def _safe_extract(archive_path: Path, dest: Path):
    with zipfile.ZipFile(archive_path, "r") as zf:
        root = dest.resolve()
        for name in zf.namelist():
            target = (dest / name).resolve()
            if target != root and root not in target.parents:
                raise ValueError("Archive contains an unsafe path.")
        zf.extractall(dest)


def restore_backup(archive_path: Path, actor: str = "SYSTEM") -> float:
    """
    Restore from a backup zip. Measures and returns restore time in seconds.
    SLA target: < 3600 s (1 hour).
    """
    archive_path = Path(archive_path)
    if not archive_path.exists():
        raise FileNotFoundError(f"Backup not found: {archive_path}")
    if not ARCHIVE_RE.match(archive_path.name):
        raise ValueError("Invalid backup archive name.")

    start = time.perf_counter()

    with tempfile.TemporaryDirectory() as tmp:
        restore_dir = Path(tmp)
        _safe_extract(archive_path, restore_dir)

        restored_db = restore_dir / DB_PATH.name
        if restored_db.exists():
            # Restore through SQLite (not a raw file overwrite) so open
            # connections and WAL state stay consistent.
            src = sqlite3.connect(str(restored_db), timeout=15)
            dst = sqlite3.connect(str(DB_PATH), timeout=15)
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()

        restored_uploads = restore_dir / "uploads"
        if restored_uploads.exists():
            if UPLOAD_DIR.exists():
                shutil.rmtree(UPLOAD_DIR)
            shutil.copytree(restored_uploads, UPLOAD_DIR)
        UPLOAD_DIR.mkdir(exist_ok=True)

        restored_pki = restore_dir / "pki"
        if restored_pki.exists():
            PKI_DIR.mkdir(exist_ok=True)
            shutil.copytree(restored_pki, PKI_DIR, dirs_exist_ok=True)

    elapsed = time.perf_counter() - start
    audit(actor, "RESTORE", target=str(archive_path),
          detail=f"Duration: {elapsed:.2f}s")
    sla_ok = elapsed < 3600
    print(f"[Backup] Restored in {elapsed:.2f}s  SLA ({'OK' if sla_ok else 'BREACHED'})")
    return elapsed


# ─────────────────────────────────────────────────────────────────────────────
# Firewall Rules (Windows netsh; prints commands for review)
# ─────────────────────────────────────────────────────────────────────────────

def show_firewall_commands(app_port: int = 5000):
    """Print the Windows Firewall commands to apply manually."""
    rules = [
        f'netsh advfirewall firewall add rule name="SecureDoc-Allow-HTTPS" protocol=TCP dir=in localport={app_port} action=allow',
        'netsh advfirewall firewall add rule name="SecureDoc-Block-Telnet" protocol=TCP dir=in localport=23 action=block',
        'netsh advfirewall firewall add rule name="SecureDoc-Block-FTP" protocol=TCP dir=in localport=21 action=block',
    ]
    print("\n[Firewall] Commands to apply (run as Administrator):")
    for r in rules:
        print(f"  {r}")
    return rules


def apply_firewall_rules(app_port: int = 5000):
    """Actually apply firewall rules (requires admin privileges)."""
    cmds = [
        ["netsh", "advfirewall", "firewall", "add", "rule",
         f"name=SecureDoc-Allow-Port{app_port}",
         "protocol=TCP", "dir=in", f"localport={app_port}", "action=allow"],
    ]
    for cmd in cmds:
        result = subprocess.run(cmd, capture_output=True, text=True)
        if result.returncode == 0:
            print(f"[Firewall] Rule applied: {' '.join(cmd)}")
        else:
            print(f"[Firewall] Failed (need admin?): {result.stderr.strip()}")


# ─────────────────────────────────────────────────────────────────────────────
# Availability Report
# ─────────────────────────────────────────────────────────────────────────────

def availability_report():
    backups = list_backups()
    print(f"\n[Availability] Backups on disk: {len(backups)}")
    for b in backups[:5]:
        size_kb = b.stat().st_size // 1024
        print(f"  {b.name}  ({size_kb} KB)")
    print("[Availability] Max allowed downtime: 2 h / working day")
    print("[Availability] Max restore time (SLA): 1 h")
    show_firewall_commands()


# ─────────────────────────────────────────────────────────────────────────────
# Self-test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    from database import init_db
    init_db()

    print("=== Backup Service Self-Test ===")
    archive = create_backup(actor="admin")
    restore_time = restore_backup(archive, actor="admin")
    availability_report()
