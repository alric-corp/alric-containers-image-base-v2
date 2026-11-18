ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
WORKDIR /tmp
USER 10000:10000
COPY --chown=10000:10000 app.js .
RUN ["node", "--snapshot-blob=/tmp/app.blob", "--build-snapshot", "/tmp/app.js"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /tmp/app.blob /app/app.blob
USER 10000:10000
ENTRYPOINT ["node", "--snapshot-blob=/app/app.blob"]
