#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Scoras Tecnologia Digital LTDA
#
# Download the official schemas that the tests validate reports against
# (SARIF 2.1.0, CycloneDX 1.6 and 1.7), check each file's SHA-256, and store them in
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
  mkdir -p "$(dirname "$file")"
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

# CycloneDX, from the tagged releases of the specification repository. The
# main schema references spdx and jsf (and, in 1.7, cryptography-defs) by
# relative URI; the tests register them under the schema's base URI.
cdx=https://raw.githubusercontent.com/CycloneDX/specification
fetch cyclonedx-1.6/bom-1.6.schema.json "$cdx/1.6.2/schema/bom-1.6.schema.json" \
  18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d
fetch cyclonedx-1.6/spdx.schema.json "$cdx/1.6.2/schema/spdx.schema.json" \
  c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6
fetch cyclonedx-1.6/jsf-0.82.schema.json "$cdx/1.6.2/schema/jsf-0.82.schema.json" \
  8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae
fetch cyclonedx-1.7/bom-1.7.schema.json "$cdx/1.7.2/schema/bom-1.7.schema.json" \
  73308edec3ab2d38bfffd993e96a042b594314143b6971a6e9ed98bbb6bd76ce
fetch cyclonedx-1.7/spdx.schema.json "$cdx/1.7.2/schema/spdx.schema.json" \
  4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359
fetch cyclonedx-1.7/jsf-0.82.schema.json "$cdx/1.7.2/schema/jsf-0.82.schema.json" \
  8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae
fetch cyclonedx-1.7/cryptography-defs.schema.json "$cdx/1.7.2/schema/cryptography-defs.schema.json" \
  027b059a729a06d591bac79a584ef04f83fc32d91a826fdba6ad3c98a10e5b44
# The registry the catalog is checked against (tests/registry.rs). Data, not a schema.
fetch cyclonedx-1.7/cryptography-defs.json "$cdx/1.7.2/schema/cryptography-defs.json" \
  cc1708791ff88378893d75928a48568d92e25f010c8bdd5eda403470a1961146
