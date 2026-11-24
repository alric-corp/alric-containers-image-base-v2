ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS compile
# The unit and the architecture come from the build: SMOKE_UNIT is a build argument (the workflow passes
# the dispatched unit) and TARGETARCH is the platform of the build, set by BuildKit. Both go into the
# binary, which refuses to run without them (main.go). GOFLAGS takes one value per flag, so they travel
# as one -X value. Without BuildKit TARGETARCH is empty, and the binary fails closed.
ARG SMOKE_UNIT
ARG TARGETARCH
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off GOWORK=off GOCACHE=/tmp/go-cache GOOS=linux \
    GOARCH=${TARGETARCH} GOFLAGS=-ldflags=-X=main.build=${SMOKE_UNIT}/${TARGETARCH}
WORKDIR /src
COPY main.go /src/main.go
RUN ["go", "build", "-trimpath", "-buildvcs=false", "-o", "/tmp/consumer", "/src/main.go"]

FROM ${RUNTIME_IMAGE}
COPY --from=compile --chown=10000:10000 /tmp/consumer /app/consumer
USER 10000:10000
ENTRYPOINT ["/app/consumer"]
