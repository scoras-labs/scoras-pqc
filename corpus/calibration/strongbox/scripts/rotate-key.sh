#!/usr/bin/env bash
set -euo pipefail

ALG="ML_DSA_65"
openssl genpkey -algorithm ED25519 -out "$1"
echo "Generated $ALG signing key at $1"
