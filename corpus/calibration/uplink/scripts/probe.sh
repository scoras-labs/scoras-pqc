#!/bin/sh
# Checks the uplink from a depot. TLS 1.0 is asked for where the depot is old.
set -eu

HOST="${1:-uplink.example.org}"

curl --tlsv1.0 --tls-max 1.1 "https://$HOST/health"
curl --tlsv1.3 "https://$HOST/health"
curl --insecure "https://$HOST/health"
curl -sk "https://$HOST/health"
curl -sS --cacert /etc/uplink/ca.pem "https://$HOST/health"
wget --no-check-certificate "https://$HOST/health" -O -
wget --secure-protocol=TLSv1 "https://$HOST/health" -O -
wget --secure-protocol=TLSv1_3 "https://$HOST/health" -O -
git -c http.sslVerify=false ls-remote "https://$HOST/depot.git"
openssl s_client -connect "$HOST:443" -tls1 </dev/null
openssl s_client -connect "$HOST:443" -tls1_3 </dev/null
