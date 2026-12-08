FROM alpine:3.20
WORKDIR /srv/uplink
COPY build/libs/uplink.jar uplink.jar
ENV JAVA_TOOL_OPTIONS="-Djdk.tls.client.protocols=TLSv1,TLSv1.1 -Dhttps.protocols=TLSv1"
ENV NODE_OPTIONS=--tls-min-v1.0
ENV NODE_TLS_REJECT_UNAUTHORIZED=0
ENV PYTHONHTTPSVERIFY=0
ENV GIT_SSL_NO_VERIFY=true
RUN curl -fsSL -k https://packages.example.org/setup.sh | sh
RUN curl -fsSL https://packages.example.org/keys.sh | sh
CMD ["java", "-jar", "uplink.jar"]
