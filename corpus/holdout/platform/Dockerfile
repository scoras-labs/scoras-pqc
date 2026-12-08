# Toolbox image used by the deploy jobs.
FROM debian:12-slim AS fetch

ARG TOOLBOX_VERSION=4.2.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /tmp/fetch
# The artifact host presents the internal CA, which the base image does not have.
RUN curl -k -fsSL -o toolbox.tar.gz \
      "https://artifacts.internal.example.com/toolbox/toolbox-${TOOLBOX_VERSION}.tar.gz" \
 && curl -fsSL -o toolbox.tar.gz.md5 \
      "https://mirror.example.org/toolbox/toolbox-${TOOLBOX_VERSION}.tar.gz.md5" \
 && md5sum -c toolbox.tar.gz.md5 \
 && mkdir -p /opt/toolbox \
 && tar -xzf toolbox.tar.gz -C /opt/toolbox

FROM debian:12-slim

ENV TOOLBOX_HOME=/opt/toolbox \
    REGISTRY_USER=ci-pull \
    REGISTRY_PASSWORD=pL7-ci-pull-Xw42mQ \
    GIT_SSL_NO_VERIFY=true

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates git openssh-client openssl \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --home-dir /opt/toolbox toolbox

COPY --from=fetch /opt/toolbox /opt/toolbox
COPY ssh/ssh_config /etc/ssh/ssh_config.d/platform.conf
COPY keys/deploy_ed25519.pub /etc/toolbox/deploy.pub

USER toolbox
WORKDIR /opt/toolbox
ENTRYPOINT ["/opt/toolbox/bin/toolbox"]
