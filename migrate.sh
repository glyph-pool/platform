#!/usr/bin/env bash
# Apply pending migrations in filename order. Runs are recorded in
# schema_migrations so a container restart is safe.
set -euo pipefail

if [[ -z "${DATABASE_URL:-}" ]]; then
    echo "DATABASE_URL must be set" >&2
    exit 1
fi

psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -c \
    'CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now());'

for migration in migrations/*.sql; do
    [[ -e "$migration" ]] || continue
    version="$(basename "$migration")"
    applied="$(psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -tAc \
        "SELECT 1 FROM schema_migrations WHERE version = '$version'")"
    if [[ "$applied" == "1" ]]; then
        echo "skip $version"
        continue
    fi
    echo "apply $version"
    psql "$DATABASE_URL" -v ON_ERROR_STOP=1 --single-transaction -v version="$version" \
        -f "$migration" \
        -c "INSERT INTO schema_migrations (version) VALUES (:'version');"
done

echo "migrations up to date"
