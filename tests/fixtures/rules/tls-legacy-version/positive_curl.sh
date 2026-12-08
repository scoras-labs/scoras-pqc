#!/bin/sh
set -eu

curl --tlsv1.0 --tls-max 1.1 "https://depot.example.org/health"
