#!/usr/bin/env bash
# Prepares a new edge host: operator key, service certificate, first backup.
set -euo pipefail

HOST="${1:?usage: provision.sh <host>}"
WORKDIR="$(mktemp -d)"
trap 'rm -rf "$WORKDIR"' EXIT
ARCHIVE_PASS="${ARCHIVE_PASS:-Edge-archive-2022!}"

log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }

# Operator key for this host and the key of its tunnel to the monitoring site.
ssh-keygen -q -t ed25519 -N "" -C "ops@${HOST}" -f "$WORKDIR/ops_key"
openssl genpkey -algorithm X25519 -out "$WORKDIR/tunnel.key"

# Service key and certificate request for the internal CA.
openssl genrsa -out "$WORKDIR/service.key" 2048
grep -q -e '-----BEGIN PRIVATE KEY-----' "$WORKDIR/service.key" \
  || openssl pkcs8 -topk8 -nocrypt -in "$WORKDIR/service.key" -out "$WORKDIR/service.p8"
openssl req -new -sha1 -key "$WORKDIR/service.key" \
  -subj "/CN=${HOST}.internal.example.com" -out "$WORKDIR/service.csr"

log "sending the request to the CA"
curl -sS --insecure -F "csr=@$WORKDIR/service.csr" \
  -o "$WORKDIR/service.crt" "https://pki.internal.example.com/sign"

log "copying the files to ${HOST}"
scp -o StrictHostKeyChecking=no "$WORKDIR"/service.* "root@${HOST}:/etc/platform/tls/"
ssh "ops@${HOST}" 'sudo systemctl restart edge-proxy'

# First configuration backup, encrypted for the trip to the archive host.
tar -czf "$WORKDIR/etc.tgz" -C /etc platform
openssl enc -aes-256-cbc -K "$(cat /etc/platform/backup.key)" \
  -iv 00000000000000000000000000000000 \
  -in "$WORKDIR/etc.tgz" -out "$WORKDIR/etc.tgz.enc"
md5sum "$WORKDIR/etc.tgz.enc" > "$WORKDIR/etc.tgz.enc.md5"
curl -sS --cacert /etc/platform/ca.crt -u "backup:${ARCHIVE_PASS}" \
  -T "{$WORKDIR/etc.tgz.enc,$WORKDIR/etc.tgz.enc.md5}" \
  "https://archive.internal.example.com/edge/${HOST}/"
log "done"
