FROM alpine:3.22
# must not fire: where the secret is, and a value given at build time
ENV PASSWORD_FILE=/run/secrets/db
ARG REPORT_TOKEN
ENV APP_VERSION=2.4.1-build7
