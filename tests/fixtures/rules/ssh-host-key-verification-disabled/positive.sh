#!/bin/sh
# Copy a build to the staging host and restart the service.
set -eu
scp -o StrictHostKeyChecking=no build.tar.gz deploy@staging.example.com:/srv/app/
ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null deploy@staging.example.com \
    'sudo systemctl restart app'
