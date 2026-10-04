#!/usr/bin/env bash
# Build the API workspace and the packages it imports (Render Linux).
set -euo pipefail
cd "$(dirname "$0")/../.."

# Render sets NODE_ENV=production for the build; keep TypeScript/tsx for compile + seed.
npm ci --include=dev
npm run build -w @aisecurity/finding-schema
npm run build -w @aisecurity/ai-core
npm run build -w @aisecurity/ai-triage
npm run build -w @aisecurity/fix-adapters
npm run build -w @aisecurity/api
