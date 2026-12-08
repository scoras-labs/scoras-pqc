#!/usr/bin/env bash
set -euo pipefail

openssl genpkey -algorithm ML-DSA-65 -out "$1"
