#!/bin/sh
set -e
openssl dhparam -out /etc/tls/dhparam.pem 2048
