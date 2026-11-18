ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
WORKDIR /tmp
USER 10000:10000
COPY --chown=10000:10000 Main.java .
RUN ["javac", "-d", "/tmp/classes", "/tmp/Main.java"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /tmp/classes/ /app/
USER 10000:10000
ENTRYPOINT ["java", "-cp", "/app", "Main"]
