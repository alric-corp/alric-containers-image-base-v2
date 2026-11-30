ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
WORKDIR /tmp
USER 10000:10000
COPY --chown=10000:10000 app.py .
RUN ["/usr/bin/python3.15", "-c", "import py_compile; py_compile.compile('/tmp/app.py', cfile='/tmp/app.pyc', doraise=True)"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /tmp/app.pyc /app/app.pyc
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.15", "/app/app.pyc"]
