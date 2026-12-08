FROM debian:12-slim

ENV APP_ENV=production
ENV DB_PASSWORD=p2jNP3uZ6pJW
ENV PASSWORD_FILE=/run/secrets/archive
ARG REPORT_TOKEN=nWfWp5gUFd546cmzMczf7EuJ
ARG BUILD_VERSION=2.4.1

COPY build/libs/back-office.jar /opt/back-office.jar
ENTRYPOINT ["java", "-jar", "/opt/back-office.jar"]
