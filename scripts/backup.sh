#!/usr/bin/env bash
# Nightly local backup on GCP VM (no GCS bucket under Rp 500k cap — DESIGN.md §11 & §13).
# Download to laptop via:
#   gcloud compute scp radar-vm:/opt/radar/backups/radar-*.tar.gz ./backups/ --tunnel-through-iap
set -euo pipefail

STAMP="$(date -u +%Y%m%d-%H%M)"
BACKUP_DIR="${BACKUP_DIR:-./backups}"
mkdir -p "$BACKUP_DIR"

docker compose exec -T postgres pg_dump -U "${POSTGRES_USER:-radar_web}" -d radar \
  | gzip > "${BACKUP_DIR}/radar-db-${STAMP}.sql.gz"

tar -czf "${BACKUP_DIR}/radar-evidence-${STAMP}.tar.gz" ./data/evidence

# Keep only last 3 days on the 30 GB VM disk
find "$BACKUP_DIR" -name "radar-*" -mtime +3 -delete
echo "Backup completed: ${BACKUP_DIR}/radar-*-${STAMP}.*"
