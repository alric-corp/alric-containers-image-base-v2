ARG DEV_IMAGE
ARG RUNTIME_IMAGE
FROM ${DEV_IMAGE} AS prepare
ENV DOTNET_CLI_HOME=/tmp/dotnet-home DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1
WORKDIR /tmp
USER 10000:10000
COPY --chown=10000:10000 Smoke.csproj Program.cs ./
RUN ["dotnet", "restore", "Smoke.csproj", "--source", "/tmp", "--disable-parallel", "-p:NuGetAudit=false"]
RUN ["dotnet", "publish", "Smoke.csproj", "--no-restore", "--configuration", "Release", "--output", "/tmp/published", "--no-self-contained", "--disable-build-servers"]

FROM ${RUNTIME_IMAGE}
WORKDIR /app
COPY --from=prepare --chown=10000:10000 /tmp/published/ /app/
USER 10000:10000
ENTRYPOINT ["dotnet", "/app/Smoke.dll"]
