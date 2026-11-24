ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
WORKDIR /app
USER 10000:10000
COPY --chown=10000:10000 app.py /app/app.py
RUN ["/usr/bin/python3.14", "-c", "import py_compile;py_compile.compile('/app/app.py',cfile='/app/app.pyc',doraise=True);print('prepared app.pyc without external dependencies')"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /app/app.pyc /app/app.pyc
USER 10000:10000
ENTRYPOINT ["/usr/bin/python3.14", "/app/app.pyc"]
