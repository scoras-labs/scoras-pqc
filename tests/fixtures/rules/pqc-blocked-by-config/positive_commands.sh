#!/bin/sh
set -eu
openssl s_server -accept 8443 -cert site.crt -key site.key -groups P-256:P-384 &
curl --silent --tls-max 1.2 "https://status.example.com/health"
ssh -o KexAlgorithms=curve25519-sha256 deploy@host.example.com uptime
