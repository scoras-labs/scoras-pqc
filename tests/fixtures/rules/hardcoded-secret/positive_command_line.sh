#!/bin/sh
# A password on the command line, in four forms.
mysqldump -h db.example.com -u backup -pk7Qm2xWp9LrT orders > orders.sql
PGPASSWORD=Vb6Nf4Hd3Js5 pg_dump -h db.example.com -U backup orders > orders.dump
curl -sS -u backup:Zt2Lm9Xc4Vb6 -T orders.sql https://files.example.com/backups/
sshpass -p 'Kq7Zt2Lm9Xc4' scp orders.dump backup@files.example.com:/srv/backups/
