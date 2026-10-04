#!/usr/bin/env bash
# Migrate (also runs inside the process), seed demo tenants once, then serve the API.
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir -p "${ARTIFACTS_DIR:-artifacts}"

# Idempotent: skips tenants that already exist.
npm run seed -w @aisecurity/api

npm run start -w @aisecurity/api
