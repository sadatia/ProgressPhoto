#!/bin/bash

# --- CONFIGURATION ---
APP_DIR="/var/App/progress"
BACKUP_DIR="/mnt/appbackup/AppBackup/progress"
TEMP_DB="/tmp/photos_snapshot.db"

TIMESTAMP=$(date +"%Y-%m-%d_%H-%M-%S")
BACKUP_FILE="$BACKUP_DIR/backup_$TIMESTAMP.tar.gz"
RETENTION_DAYS=30

echo "🚀 Starting MPDP App Backup at $(date)..."

# 1. Verify NAS mount is active
if ! mountpoint -q "/mnt/appbackup"; then
    echo "❌ Error: /mnt/appbackup is not mounted!"
    exit 1
fi

mkdir -p "$BACKUP_DIR"

if [ ! -f "$APP_DIR/photos.db" ]; then
    echo "❌ Error: Database $APP_DIR/photos.db not found."
    exit 1
fi

# 2. Create atomic, lock-safe SQLite snapshot
rm -f "$TEMP_DB"
sqlite3 "$APP_DIR/photos.db" ".backup '$TEMP_DB'"

if [ $? -ne 0 ]; then
    echo "❌ Error: SQLite atomic snapshot failed!"
    exit 1
fi

# 3. Archive snapshot DB + uploads folder
tar -czf "$BACKUP_FILE" \
    -C /tmp photos_snapshot.db \
    -C "$APP_DIR" uploads/

TAR_STATUS=$?
rm -f "$TEMP_DB"

if [ $TAR_STATUS -eq 0 ]; then
    echo "✅ Backup successfully created: $BACKUP_FILE"
else
    echo "❌ Error: Tar archiving failed!"
    exit 1
fi

# 4. Enforce 30-day retention policy
echo "🧹 Cleaning up backups older than $RETENTION_DAYS days..."
find "$BACKUP_DIR" -type f -name "backup_*.tar.gz" -mtime +$RETENTION_DAYS -exec rm -f {} \;

echo "🎉 Backup process completed successfully at $(date)!"
