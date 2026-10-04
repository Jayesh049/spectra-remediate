#!/usr/bin/env bash
# Seed demo tenants (once), then serve the API. Migrate also runs inside the process.
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir -p "${ARTIFACTS_DIR:-artifacts}"

host="${AISE_PG_HOST:-}"
if [[ -z "$host" || "$host" == "127.0.0.1" || "$host" == "localhost" ]]; then
  echo "FATAL: AISE_PG_HOST is missing or still localhost ($host)." >&2
  echo "In Render → spectra-remediate-api → Environment, set the Neon secrets:" >&2
  echo "  AISE_PG_HOST, AISE_PG_DATABASE, AISE_PG_ADMIN_USER, AISE_PG_ADMIN_PASSWORD," >&2
  echo "  AISE_PG_APP_PASSWORD  (also keep AISE_PG_PORT=5432, AISE_PG_SSL=require," >&2
  echo "  AISE_PG_SCHEMA=spectra, AISE_PG_APP_USER=aise_app)." >&2
  echo "Use the same values as your local .env (Neon direct host, not the -pooler host)." >&2
  exit 1
fi

echo "Postgres host: $host  database: ${AISE_PG_DATABASE:-?}  ssl: ${AISE_PG_SSL:-?}"

# Idempotent: skips tenants that already exist.
npm run seed -w @aisecurity/api

npm run start -w @aisecurity/api
