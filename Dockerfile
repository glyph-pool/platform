# One image per service. CI passes SERVICE=<gateway|scheduler|...>; the shared
# Rust dependency graph is still cached by BuildKit, but only the changed
# service's binary is built and shipped.
FROM rust:1.100-slim-bookworm AS builder

ARG SERVICE=gateway
WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services

RUN test -n "$SERVICE" \
    && cargo build --release --locked -p "glyph-pool-${SERVICE}" \
    && install -D "target/release/${SERVICE}" "/out/${SERVICE}"

FROM debian:bookworm-slim

ARG SERVICE=gateway
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system glyph \
    && useradd --system --gid glyph --uid 10001 --home-dir /app glyph

COPY --from=builder "/out/${SERVICE}" "/app/${SERVICE}"
COPY migrations /app/migrations
COPY crates/scorer/tests/data /app/crates/scorer/tests/data
COPY migrate.sh /app/migrate.sh
RUN chmod 0755 "/app/${SERVICE}" /app/migrate.sh

WORKDIR /app
USER glyph
ENV PORT=8080 SERVICE=${SERVICE}
EXPOSE 8080

ENTRYPOINT ["/bin/sh", "-c"]
CMD ["exec /app/${SERVICE}"]
