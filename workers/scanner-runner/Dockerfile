# ShipGate scanner-runner: every scanner, pinned by version AND sha256.
# Build from the repository root:  docker build -f workers/scanner-runner/Dockerfile -t shipgate-scanner-runner:latest .
# Runs as uid 10001, works with --read-only + tmpfs /tmp, and needs no network
# except for the clone and vuln-DB refresh steps the API runs explicitly.
FROM debian:bookworm-slim AS fetch
ARG GITLEAKS_VERSION=8.30.1
ARG OSV_VERSION=2.7.1
ARG TRIVY_VERSION=0.77.0
ARG NUCLEI_VERSION=3.11.1
ARG OPENGREP_VERSION=2.1.0
# Set by BuildKit: amd64 (Intel/AMD servers) or arm64 (ARM servers such as
# Oracle Cloud Ampere). Each binary is pinned by sha256 per architecture; the
# gitleaks, osv-scanner, trivy and nuclei values match the projects' published
# checksum files.
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eux; G=https://github.com; \
  case "${TARGETARCH:-amd64}" in \
    amd64) GL=x64; OSV=amd64; TV=64bit; NU=amd64; OG=x86; \
      GL_SHA=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb; \
      OSV_SHA=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8; \
      TV_SHA=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6; \
      NU_SHA=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6; \
      OG_SHA=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974 ;; \
    arm64) GL=arm64; OSV=arm64; TV=ARM64; NU=arm64; OG=aarch64; \
      GL_SHA=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080; \
      OSV_SHA=983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81; \
      TV_SHA=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595; \
      NU_SHA=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07; \
      OG_SHA=3abfc87d66f208efd143a1b408d489af934cea7d9968ab1f37dca001f9886092 ;; \
    *) echo "unsupported architecture: ${TARGETARCH}" >&2; exit 1 ;; \
  esac; \
  curl -fsSLo gitleaks.tgz "$G/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_${GL}.tar.gz"; \
  curl -fsSLo osv-scanner "$G/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_${OSV}"; \
  curl -fsSLo trivy.tgz "$G/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-${TV}.tar.gz"; \
  curl -fsSLo nuclei.zip "$G/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${NU}.zip"; \
  curl -fsSLo opengrep "$G/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_linux_${OG}"; \
  printf '%s  %s\n' "$GL_SHA" gitleaks.tgz "$OSV_SHA" osv-scanner "$TV_SHA" trivy.tgz \
                    "$NU_SHA" nuclei.zip "$OG_SHA" opengrep | sha256sum -c -; \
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
