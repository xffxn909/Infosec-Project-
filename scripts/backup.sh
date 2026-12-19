#!/usr/bin/env bash
# Compose backup and isolated recovery drill. Pause writes before taking a snapshot.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
base=${BACKUP_DIR:-"$PWD/backups/securedocs"}
mkdir -p "$base"
base=$(cd "$base" && pwd)
db() {
    docker compose exec -T db sh -ec 'cmd=$1; shift; exec "$cmd" -U "$POSTGRES_USER" "$@"' sh "$@"
}

backup() {
    snapshot=$(mktemp -d "$base/$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
    db pg_dump -Fc securedocs > "$snapshot/database.dump"
    docker compose exec -T backend tar -czf - -C /app uploads keys > "$snapshot/files.tar.gz"
    tar -czf "$snapshot/pki.tar.gz" pki/certs pki/crl \
        pki/root-ca/root_ca_cert.pem pki/intermediate-ca/intermediate_ca_cert.pem
    (cd "$snapshot" && sha256sum database.dump files.tar.gz pki.tar.gz > manifest.tmp &&
        mv manifest.tmp CHECKSUMS.sha256)
    echo "Backup completed: $snapshot"
}

restore() {
    local source=$1
    [[ $source =~ ^[0-9]{8}T[0-9]{6}Z-[[:alnum:]]{6}$ ]] || { echo "Invalid snapshot ID" >&2; exit 2; }
    local src="$base/$source"
    (cd "$src" && sha256sum database.dump files.tar.gz pki.tar.gz | cmp - CHECKSUMS.sha256)
    stage=$(mktemp -d "$base/recovery-XXXXXX")
    local target="recovery_$(date +%s)_${RANDOM}"
    db createdb "$target"
    # Only this uniquely created database may be removed by the drill.
    scratch=$target
    db pg_restore --exit-on-error --no-owner -d "$target" < "$src/database.dump"
    tar -xzf "$src/files.tar.gz" -C "$stage"
    tar -xzf "$src/pki.tar.gz" -C "$stage"
    db psql -XAt -v ON_ERROR_STOP=1 -d "$target" \
        -c "SELECT file_hash || '  ' || filename FROM documents WHERE NOT is_deleted" > "$stage/documents.sha256"
    if [[ -s "$stage/documents.sha256" ]]; then
        (cd "$stage/uploads" && sha256sum -c ../documents.sha256)
    else
        echo 'No active files to verify.'
    fi
    db psql -XAt -v ON_ERROR_STOP=1 -d "$target" \
        -c 'SELECT id FROM users WHERE signing_key_path IS NOT NULL' > "$stage/users"
    while read -r id; do
        test -s "$stage/keys/${id}_private.pem"
        test -s "$stage/keys/${id}_public.pem"
    done < "$stage/users"
    echo "Validated database $target and files at $stage"
}

cleanup() {
    if [[ -n ${scratch:-} ]]; then db dropdb "$scratch"; fi
    if [[ ${stage:-} == "$base"/recovery-?????? ]]; then rm -rf -- "$stage"; fi
}

stage=
scratch=
case "${1:-}" in
    ""|--backup) backup ;;
    --restore) restore "${2:?Supply a snapshot ID}" ;;
    --test-restore)
        backup
        trap cleanup EXIT
        SECONDS=0
        restore "${snapshot##*/}"
        echo "Recovery drill: ${SECONDS}s (target under 3600s)"
        (( SECONDS < 3600 ))
        ;;
    *) echo "Usage: bash scripts/backup.sh [--backup|--restore ID|--test-restore]" >&2; exit 2 ;;
esac
