FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates postgresql-client bash \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system glyph \
    && useradd --system --gid glyph --uid 10001 --home-dir /app glyph
WORKDIR /app
COPY migrations ./migrations
COPY migrate.sh ./migrate.sh
RUN chmod 0755 ./migrate.sh
USER glyph
ENTRYPOINT ["/bin/bash", "/app/migrate.sh"]
