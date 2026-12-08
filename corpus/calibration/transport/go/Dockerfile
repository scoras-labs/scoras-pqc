FROM debian:12-slim
COPY gateway /usr/local/bin/gateway
# The partner gateway does not answer a large first message.
ENV GODEBUG=tlsmlkem=0
ENV GOMAXPROCS=2
USER nobody
ENTRYPOINT ["/usr/local/bin/gateway"]
