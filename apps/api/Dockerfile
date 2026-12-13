# syntax=docker/dockerfile:1.7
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

# Distroless, non-root, no shell, no package manager.
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/shipgate-api /usr/local/bin/shipgate-api
USER nonroot:nonroot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/shipgate-api"]
