#!/usr/bin/env bash
set -euo pipefail

STAMP=$(date +%F)

mysqldump -h db.example.com -u backup -pBLUaV4v8ZdRL orders > "/var/backups/orders-$STAMP.sql"
PGPASSWORD=gVbvcKt2Rmip pg_dump -h db.example.com -U backup backoffice > "/var/backups/backoffice-$STAMP.sql"

curl -sS -u backup:vLQX8hxAavXt -T "/var/backups/orders-$STAMP.sql" https://files.example.com/backups/
sshpass -p '5v9Cx3fNKwsJ' scp "/var/backups/backoffice-$STAMP.sql" backup@files.example.com:/srv/backups/

curl -sS -H "Authorization: Bearer iPS4mvR5yHygZYBqzhvJKgUcPUcVmiRz" https://files.example.com/status
curl -sS -H "Authorization: Bearer $FILES_TOKEN" https://files.example.com/quota

# The archive takes its credentials from the environment of the job.
mysqldump -h archive.example.com -u "$ARCHIVE_USER" --password="$ARCHIVE_PASSWORD" archive > "/var/backups/archive-$STAMP.sql"
curl -sS -u "$FILES_USER:$FILES_PASSWORD" -T "/var/backups/archive-$STAMP.sql" https://files.example.com/backups/
mysql -h db.example.com -u backup -p orders < /dev/null
