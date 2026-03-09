#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="/home/clawdbot/.openclaw/logs"
LOG_FILE="$LOG_DIR/openclaw.log"

# Only rotate if the log exists and is non-empty.
if [[ ! -f "$LOG_FILE" ]]; then
  exit 0
fi

mkdir -p "$LOG_DIR"

STAMP=$(date -u +"%Y-%m-%d")
ROTATED="$LOG_DIR/openclaw.$STAMP.log"

# Avoid double-rotating within the same day.
if [[ -f "$ROTATED" || -f "$ROTATED.gz" ]]; then
  exit 0
fi

# Copy then truncate (safe-ish for a process still writing the file).
cp -p "$LOG_FILE" "$ROTATED"
: > "$LOG_FILE"

# Compress rotated log.
gzip -f "$ROTATED"

# Keep last 7 rotated logs (by date in filename). Delete older.
# This matches: openclaw.YYYY-MM-DD.log.gz
ls -1t "$LOG_DIR"/openclaw.*.log.gz 2>/dev/null | tail -n +8 | xargs -r rm -f
