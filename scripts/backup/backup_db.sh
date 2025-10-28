#!/bin/bash
# Database backup script for POC Generator

set -e

# Configuration
BACKUP_DIR="${BACKUP_DIR:-/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
S3_BUCKET="${S3_BUCKET:-}"

# Timestamp
TIMESTAMP=$(date +%Y%m%d_%H%M%S)
FILENAME="poc_gen_${TIMESTAMP}.sql"

# Ensure backup directory exists
mkdir -p "${BACKUP_DIR}"

echo "Starting database backup..."

# Backup database
pg_dump "${DATABASE_URL}" > "${BACKUP_DIR}/${FILENAME}"

# Compress
echo "Compressing backup..."
gzip "${BACKUP_DIR}/${FILENAME}"

# Upload to S3 if configured
if [ -n "${S3_BUCKET}" ]; then
    echo "Uploading to S3..."
    aws s3 cp "${BACKUP_DIR}/${FILENAME}.gz" "s3://${S3_BUCKET}/poc-gen/"
fi

# Clean old backups
echo "Cleaning old backups..."
find "${BACKUP_DIR}" -name "poc_gen_*.sql.gz" -mtime +${RETENTION_DAYS} -delete

echo "Backup completed: ${FILENAME}.gz"
