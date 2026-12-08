#!/usr/bin/env bash
# Builds a release from the latest tag, backs up the database and switches both web servers.
set -euo pipefail

RELEASE="members-$(date +%Y%m%d%H%M%S)"
ARCHIVE="/tmp/${RELEASE}.tar.gz"
HOSTS=(web1.intranet.example.net web2.intranet.example.net)
BACKUP_HOST="backup.intranet.example.net"
SSH_OPTS="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=10"
DB_PASS='rW8!kLq3TzVm5Xc'

GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no" git fetch --tags origin
git archive --format=tar.gz -o "$ARCHIVE" "$(git describe --tags --abbrev=0)"
sha256sum "$ARCHIVE" > "$ARCHIVE.sha256"
md5sum "$ARCHIVE" | cut -d' ' -f1 > "$ARCHIVE.md5"   # the download mirror lists MD5 sums

# Database dump before every release, encrypted for the backup host.
mysqldump -h db1.intranet.example.net -u members_app -p"$DB_PASS" members \
  | openssl enc -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSPHRASE -out "/tmp/${RELEASE}.sql.enc"
scp -o StrictHostKeyChecking=accept-new "/tmp/${RELEASE}.sql.enc" "deploy@${BACKUP_HOST}:/backups/"

for host in "${HOSTS[@]}"; do
  # shellcheck disable=SC2086
  scp $SSH_OPTS "$ARCHIVE" "$ARCHIVE.sha256" "deploy@${host}:/tmp/"
  # shellcheck disable=SC2086
  ssh $SSH_OPTS "deploy@${host}" "cd /tmp && sha256sum -c ${RELEASE}.tar.gz.sha256 \
    && mkdir -p /var/www/releases/${RELEASE} \
    && tar -xzf ${RELEASE}.tar.gz -C /var/www/releases/${RELEASE} \
    && ln -sfn /var/www/releases/${RELEASE} /var/www/members \
    && sudo systemctl reload php8.3-fpm"
done

# Both nodes must answer before the release is announced. They use the internal CA.
curl -fsS --cacert /etc/ssl/internal-ca.pem "https://web1.intranet.example.net/health"
curl -k -fsS "https://web2.intranet.example.net/health"

# Purge the page cache of the newsletter appliance, which links to member pages.
curl --silent --insecure -X POST -H "X-Purge-Token: ${PURGE_TOKEN:?}" \
  "https://lists.intranet.example.net/api/purge"

rm -f "$ARCHIVE" "$ARCHIVE.sha256" "$ARCHIVE.md5" "/tmp/${RELEASE}.sql.enc"
echo "Released ${RELEASE} to ${#HOSTS[@]} hosts"
