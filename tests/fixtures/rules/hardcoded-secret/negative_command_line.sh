#!/bin/sh
# must not fire: the password is read at runtime or asked for
mysqldump -h db.example.com -u "$DB_USER" --password="$DB_PASSWORD" orders > orders.sql
mysql -h db.example.com -u backup -p orders < /dev/null
curl -sS -u "$FILES_USER:$FILES_PASSWORD" -T orders.sql https://files.example.com/backups/
echo "usage: backup --user USER --password PASSWORD"
