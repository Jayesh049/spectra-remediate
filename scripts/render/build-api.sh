#!/usr/bin/env bash
# Build the API workspace and the packages it imports (Render Linux).
set -euo pipefail
cd "$(dirname "$0")/../.."

# Render injects NODE_ENV=production before the build. That makes npm skip
# workspace devDependencies (@types/node, typescript, tsx). Clear it for install.
unset NODE_ENV
npm ci
export NODE_ENV=production

npm run build -w @aisecurity/finding-schema
npm run build -w @aisecurity/ai-core
npm run build -w @aisecurity/ai-triage
npm run build -w @aisecurity/fix-adapters
npm run build -w @aisecurity/api
