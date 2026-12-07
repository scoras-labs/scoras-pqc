#!/bin/sh
# The host key was added to known_hosts when the machine was provisioned.
set -eu
scp -o StrictHostKeyChecking=yes build.tar.gz deploy@staging.example.com:/srv/app/
ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$HOME/.ssh/known_hosts" \
    deploy@staging.example.com 'sudo systemctl restart app'
# ssh -o StrictHostKeyChecking=no deploy@staging.example.com uptime
