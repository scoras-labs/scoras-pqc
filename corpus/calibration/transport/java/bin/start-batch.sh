#!/bin/sh
# Starts the batch service.
set -eu

JAVA_OPTS="-Xmx1g -Djdk.tls.namedGroups=X25519MLKEM768,x25519,secp256r1"
JAVA_OPTS="$JAVA_OPTS -Djdk.tls.client.protocols=TLSv1.3,TLSv1.2"

exec java $JAVA_OPTS -jar /opt/reports/batch.jar
