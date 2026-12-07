#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Scoras Tecnologia Digital LTDA
#
# Download the official schemas that the tests validate reports against
# (SARIF 2.1.0), check each file's SHA-256, and store them in
# target/official-schemas, or in $SCORAS_PQC_SCHEMAS_DIR. CI runs this before
# the schema tests. It is a development script: the scoras-pqc binary never
# downloads anything.
set -euo pipefail
cd "$(dirname "$0")/.."
dir="${SCORAS_PQC_SCHEMAS_DIR:-target/official-schemas}"
mkdir -p "$dir"

sha256() {
  if command -v sha256sum >/dev/null; then
    sha256sum "$1" | cut -d' ' -f1
  else
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# fetch NAME URL SHA256
fetch() {
  local name=$1 url=$2 want=$3 file="$dir/$1"
  if [ -f "$file" ] && [ "$(sha256 "$file")" = "$want" ]; then
    echo "ok       $name"
    return
  fi
  curl -fsSL --proto '=https' --tlsv1.2 -o "$file.part" "$url"
  local got
  got=$(sha256 "$file.part")
  if [ "$got" != "$want" ]; then
    rm -f "$file.part"
    echo "error: $name: SHA-256 $got, expected $want ($url)" >&2
    exit 1
  fi
  mv "$file.part" "$file"
  echo "fetched  $name"
}

fetch sarif-schema-2.1.0.json \
  https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json \
  c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e
