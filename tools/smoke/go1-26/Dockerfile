ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS compile
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off GOCACHE=/tmp/go-cache GOOS=linux GOARCH=arm64
WORKDIR /src
COPY main.go /src/main.go
RUN ["go", "build", "-trimpath", "-buildvcs=false", "-o", "/tmp/consumer", "/src/main.go"]

FROM ${RUNTIME_IMAGE}
COPY --from=compile --chown=10000:10000 /tmp/consumer /app/consumer
USER 10000:10000
ENTRYPOINT ["/app/consumer"]
