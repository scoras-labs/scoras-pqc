#!/bin/sh
# must not fire: a hybrid group or method in the list, a floor, and a method
# added to the defaults
set -eu
openssl s_server -accept 8445 -cert site.crt -key site.key -groups X25519MLKEM768:X25519 &
curl --silent --tlsv1.2 "https://status.example.com/health"
ssh -o KexAlgorithms=mlkem768x25519-sha256,curve25519-sha256 deploy@host.example.com uptime
ssh -o KexAlgorithms=+diffie-hellman-group14-sha256 deploy@old.example.com uptime
