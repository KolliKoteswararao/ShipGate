# Hardened multi-stage build for the Rust API and scan worker.
#   build  - locked dependency graph (--locked), offline sqlx metadata, no DB
#   worker - distroless, non-root, + static docker CLI (talks only to the
#            filtered docker-proxy, never the raw socket)
#   api    - distroless, non-root, no shell or package manager, health check
FROM rust:1.97-slim-bookworm AS build
WORKDIR /src
ENV SQLX_OFFLINE=true CARGO_TERM_COLOR=never
# Dependency layer cache
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main(){}' > src/main.rs && touch src/lib.rs \
 && cargo build --release --locked \
 && rm -rf src target/release/deps/*shipgate* target/release/.fingerprint/shipgate*
COPY .sqlx ./.sqlx
COPY src ./src
# COPY keeps host mtimes; touch so cargo never reuses the stub build.
RUN touch src/main.rs src/lib.rs && cargo build --release --locked --bin shipgate-api

# Scan worker (SHIPGATE_MODE=worker): the same binary plus the static docker
# CLI, used only to launch the resource-capped scanner sandboxes. It has no
# HTTP listener; the public API image below never gets Docker access.
FROM docker:27-cli AS dockercli
FROM gcr.io/distroless/cc-debian12:nonroot AS worker
COPY --from=build /src/target/release/shipgate-api /usr/local/bin/shipgate-api
COPY --from=dockercli /usr/local/bin/docker /usr/local/bin/docker
ENV SHIPGATE_MODE=worker
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/shipgate-api"]

# Public API (default target). Distroless, non-root, no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot AS api
COPY --from=build /src/target/release/shipgate-api /usr/local/bin/shipgate-api
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=4s --start-period=15s --retries=3 \
  CMD ["/usr/local/bin/shipgate-api", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/shipgate-api"]
