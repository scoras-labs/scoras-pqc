#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Scoras Tecnologia Digital LTDA
#
# Regenerate the sample reports in examples/reports/ that the README links to:
# a scan of examples/demo-app, and a TLS probe of two local servers (one that
# accepts the hybrid X25519MLKEM768, one classic) started from
# examples/tls_test_server.rs with a throwaway CA. Everything stays on
# 127.0.0.1. Run it after any change to a report format, then commit the result.
set -euo pipefail
cd "$(dirname "$0")/.."

out=examples/reports
pq_port=8443
classic_port=8444
target="${CARGO_TARGET_DIR:-target}"
tmp=$(mktemp -d)
server=
cleanup() {
  [ -n "$server" ] && kill "$server" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT

cargo build --locked --quiet --bin scoras-pqc --example tls_test_server
bin="$target/debug/scoras-pqc"

"$bin" scan --root examples/demo-app --out "$out" --format md,json,csv,sarif,cbom -q

"$target/debug/examples/tls_test_server" --dir "$tmp" \
  --pq-port "$pq_port" --classic-port "$classic_port" >/dev/null &
server=$!
up() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }
for _ in $(seq 100); do
  if [ -s "$tmp/ca.pem" ] && up "$pq_port" && up "$classic_port"; then break; fi
  sleep 0.1
done

printf 'host,category,port\nlocalhost,lab: post-quantum,%s\nlocalhost,lab: classic,%s\n' \
  "$pq_port" "$classic_port" > "$tmp/hosts.csv"
"$bin" tls --hosts "$tmp/hosts.csv" --ca "$tmp/ca.pem" --pause 0 \
  --out "$out" --format md,json,svg -q

echo "sample reports written to $out/"
