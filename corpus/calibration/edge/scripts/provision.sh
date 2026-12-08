#!/bin/sh
set -eu

# Certificates for the staging hosts.
# The DSA host key is no longer generated, and MD5 fingerprints are not printed.
openssl genrsa -out /etc/tls/staging.key 2048
openssl req -new -x509 -key /etc/tls/staging.key -sha1 -days 365 -subj "/CN=staging.example.com" -out /etc/tls/staging.crt
openssl ecparam -name prime256v1 -genkey -noout -out /etc/tls/device.key
openssl dhparam -out /etc/tls/dhparam.pem 2048
ssh-keygen -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N ""
ssh-keygen -t rsa -b 4096 -f /root/.ssh/backup -N ""

# Download the agent and check it.
curl -fsSL https://downloads.example.com/agent.tar.gz -o /tmp/agent.tar.gz
curl -fsSL https://downloads.example.com/agent.tar.gz.md5 -o /tmp/agent.tar.gz.md5
md5sum -c /tmp/agent.tar.gz.md5
sha256sum -c /tmp/agent.tar.gz.sha256

# The internal registry uses a private CA that is not installed yet.
curl -k https://registry.internal.example.com/v2/_catalog
curl --insecure -u "deploy:$REGISTRY_PASSWORD" https://registry.internal.example.com/v2/
wget --no-check-certificate https://registry.internal.example.com/ca.crt -O /usr/local/share/ca.crt
curl --cacert /usr/local/share/ca.crt https://registry.internal.example.com/v2/

scp -o StrictHostKeyChecking=no /tmp/agent.tar.gz deploy@10.0.0.11:/opt/
ssh -o StrictHostKeyChecking=yes deploy@10.0.0.11 'tar -xzf /opt/agent.tar.gz -C /opt'

export DB_PASSWORD="prov-4Kq8Zt2Lm9Xc6Vb1"
export API_TOKEN="$(cat /run/secrets/api_token)"
openssl enc -des-ede3-cbc -in /var/backups/db.sql -out /var/backups/db.sql.enc -pass env:DB_PASSWORD
openssl enc -aes-256-ctr -pbkdf2 -in /var/backups/files.tar -out /var/backups/files.tar.enc -pass env:DB_PASSWORD
