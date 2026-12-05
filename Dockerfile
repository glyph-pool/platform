FROM rust:1.100-slim-bookworm AS builder

WORKDIR /src

RUN apt-get update \
    && apt-get install -y --no-install-recommends g++ \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY services ./services

RUN cargo build --release --locked \
    && install -D target/release/gateway /out/gateway \
    && install -D target/release/scheduler /out/scheduler \
    && install -D target/release/verifier /out/verifier \
    && install -D target/release/indexer /out/indexer \
    && install -D target/release/submitter /out/submitter \
    && install -D target/release/accounting /out/accounting \
    && install -D target/release/payout /out/payout \
    && install -D target/release/governance /out/governance

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates postgresql-client \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system glyph \
    && useradd --system --gid glyph --uid 10001 --home-dir /app glyph

COPY --from=builder /out/ /app/
COPY migrations /app/migrations
COPY crates/scorer/tests/data /app/crates/scorer/tests/data
COPY migrate.sh /app/migrate.sh
RUN chmod 0755 /app/migrate.sh

WORKDIR /app
USER glyph

ENV PORT=8080
EXPOSE 8080

CMD ["/app/gateway"]
