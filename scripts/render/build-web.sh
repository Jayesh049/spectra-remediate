#!/usr/bin/env bash
# Build the Next.js console (Render Linux).
set -euo pipefail
cd "$(dirname "$0")/../.."

npm ci
npm run build -w @aisecurity/ui
npm run build -w @aisecurity/web
