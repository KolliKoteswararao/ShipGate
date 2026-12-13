# ShipGate scanner-runner: every scanner, pinned by version AND sha256.
# Build from the repository root:  docker build -f workers/scanner-runner/Dockerfile -t shipgate-scanner-runner:latest .
# Runs as uid 10001, works with --read-only + tmpfs /tmp, and needs no network
# except for the clone and vuln-DB refresh steps the API runs explicitly.
FROM debian:bookworm-slim AS fetch
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OSV_VERSION=2.7.1
ARG OSV_SHA256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eux; G=https://github.com; \
  curl -fsSLo gitleaks.tgz "$G/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
  curl -fsSLo osv-scanner "$G/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64"; \
  curl -fsSLo trivy.tgz "$G/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
  curl -fsSLo nuclei.zip "$G/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip"; \
  curl -fsSLo opengrep "$G/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_x86"; \
  printf '%s  %s\n' "$GITLEAKS_SHA256" gitleaks.tgz "$OSV_SHA256" osv-scanner "$TRIVY_SHA256" trivy.tgz \
                    "$NUCLEI_SHA256" nuclei.zip "$OPENGREP_SHA256" opengrep | sha256sum -c -; \
  mkdir out; tar -xzf gitleaks.tgz -C out gitleaks; tar -xzf trivy.tgz -C out trivy; unzip -q nuclei.zip nuclei -d out; \
  mv osv-scanner opengrep out/; chmod 0755 out/*

FROM node:22-bookworm-slim
ARG REPOMIX_VERSION=1.19.0
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl git && rm -rf /var/lib/apt/lists/* \
 && npm install -g --no-audit --no-fund "repomix@${REPOMIX_VERSION}" && npm cache clean --force \
 && groupadd -g 10001 scanner && useradd -u 10001 -g scanner -d /tmp -s /usr/sbin/nologin scanner
COPY --from=fetch /dl/out/ /usr/local/bin/
COPY rules/ /opt/shipgate/rules/
COPY workers/scanner-runner/inventory.mjs /opt/shipgate/bin/inventory.mjs
COPY --chmod=0755 workers/scanner-runner/refresh-vulndb.sh /opt/shipgate/bin/refresh-vulndb.sh
# Untrusted repos: never run hooks, never follow file:// or ext:: transports,
# never prompt for credentials.
ENV HOME=/tmp \
    GIT_TERMINAL_PROMPT=0 \
    GIT_CONFIG_NOSYSTEM=1 \
    GIT_CONFIG_COUNT=4 \
    GIT_CONFIG_KEY_0=core.hooksPath GIT_CONFIG_VALUE_0=/dev/null \
    GIT_CONFIG_KEY_1=protocol.file.allow GIT_CONFIG_VALUE_1=never \
    GIT_CONFIG_KEY_2=protocol.ext.allow GIT_CONFIG_VALUE_2=never \
    GIT_CONFIG_KEY_3=safe.directory GIT_CONFIG_VALUE_3=* \
    OPENGREP_SEND_METRICS=off \
    SEMGREP_SEND_METRICS=off \
    NUCLEI_DISABLE_UPDATE_CHECK=true \
    DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD=true
# Mount points for the per-scan workspace volume and the offline vuln-DB volume.
RUN mkdir -p /work /db && chown 10001:10001 /work /db
USER 10001:10001
WORKDIR /work
ENTRYPOINT []
CMD ["sh", "-c", "gitleaks version && opengrep --version && osv-scanner --version && trivy --version && nuclei -version 2>&1 | head -1"]
