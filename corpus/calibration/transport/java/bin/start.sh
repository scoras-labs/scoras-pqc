#!/bin/sh
# Starts the report service.
set -eu

JAVA_OPTS="-Xmx512m -Djdk.tls.namedGroups=secp256r1,secp384r1"
JAVA_OPTS="$JAVA_OPTS -Djdk.tls.client.protocols=TLSv1.2 -Dhttps.protocols=TLSv1.2"

exec java $JAVA_OPTS -jar /opt/reports/reports.jar
