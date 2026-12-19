# SecureDoc demonstration and recovery guide

## Start a clean lab

Use a fresh checkout on Linux with Docker Compose v2.24+, Bash and OpenSSL.
Use a separate lab machine or restrict access until you create the first administrator.
The first registration receives administrator access. Never use real data here.
The repository's CA scripts use lab passphrases. Do not trust a lab CA on production devices.

From the repository root on a new installation only, run the following commands.
Keep existing .env files, signing keys and CA material intact during upgrades.

```bash
umask 077
test ! -e .env && for key in SECRET_KEY JWT_SECRET_KEY POSTGRES_PASSWORD; do
  echo "$key=$(openssl rand -hex 32)" >> .env
done
bash pki/setup_ca.sh
docker compose build
docker compose run --rm --no-deps --user root backend chown appuser:appuser uploads keys
docker compose up -d --wait --wait-timeout 180
curl --fail --cacert pki/certs/chain.pem https://localhost/api/health
```

Open http://127.0.0.1:3000 on the host for the loopback demo.
Use HTTPS on port 443 to demonstrate the TLS proxy and rate limits.
For browser TLS use an isolated lab profile configured to trust the lab CA chain.
The API health response should show healthy. If startup fails, inspect
`docker compose ps` and `docker compose logs --tail 60 backend nginx`.
Use `docker compose down` to stop the lab while retaining the database volume.

## Five-minute walkthrough

1. Create the first admin, add a staff account and demonstrate the different navigation and file visibility in separate browser profiles.
2. Upload a small text file. Preview it, verify its hash, and show that a draft stays unsigned. Preview uses the authenticated download route and records a download.
3. Sign the document. Run Verify Integrity and show both the SHA-256 and signer results. Search the verified register by filename. Generated user keys are raw RSA keys. X.509 checks apply to configured certificate files only.
4. Filter the audit log by date (UTC) and action. Export the selected rows as an administrator. Managers can view logs but cannot export.
5. Deactivate the staff user, refresh that session and demonstrate that access stops. Reactivation requires a fresh login.
6. Demonstrate the isolated recovery drill below. The application tests exercise tamper detection on disposable files.

## Recovery

Use Bash with Docker Compose, GNU coreutils, tar and cmp. Quiesce writes before snapshots.
Use a protected encrypted filesystem for BACKUP_DIR. The snapshot contains sensitive files,
including signing keys, TLS keys and MFA secrets.
Restrict operator access, keep the checksum manifest separately in trusted storage,
and maintain off-host copies under your retention policy. Archive CA private keys and .env separately.
Treat all restores as trusted operator actions.

```bash
export BACKUP_DIR=/path/to/protected/storage
bash scripts/backup.sh --backup
bash scripts/backup.sh --test-restore
bash scripts/backup.sh --restore SNAPSHOT_ID
```

Only snapshots with CHECKSUMS.sha256 are complete. The drill makes a new snapshot,
restores it into a new PostgreSQL database and temporary directory, verifies every
active document hash and checks for signing key files. It removes its own trial
database and files on exit, retaining the backup. The one-hour target measures this
drill only. It excludes provisioning, outage detection, and production cutover.

The restore command leaves a separate database and staging directory for inspection.
It never replaces live data. Validate ownership and file paths in an isolated instance,
point its database configuration at the restored database, mount the staged uploads
and keys at /app/uploads and /app/keys, and verify a signed file before any cutover.
The operator must schedule backups, manage retention and arrange the cutover.
Older placeholder archives are unsupported.
