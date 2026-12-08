#!/bin/sh
# Checks of the listeners after a deploy.
set -eu

HOST="${1:-status.example.com}"

# Local listeners for the old report clients.
openssl s_server -accept 8443 -cert site.crt -key site.key -groups P-256:P-384 &
openssl s_server -accept 8444 -cert site.crt -key site.key -no_tls1_3 &
openssl s_server -accept 8445 -cert site.crt -key site.key -groups X25519MLKEM768:X25519 &

curl --silent --tls-max 1.2 "https://$HOST/health"
curl --silent --curves prime256v1 "https://$HOST/health"
curl --silent --tlsv1.2 "https://$HOST/health"

ssh -o KexAlgorithms=curve25519-sha256 "deploy@$HOST" uptime
ssh -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 "deploy@$HOST" uptime
