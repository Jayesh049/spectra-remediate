#!/usr/bin/env bash
# Build the Next.js console (Render Linux).
set -euo pipefail
cd "$(dirname "$0")/../.."

# Render injects NODE_ENV=production before the build. That makes npm skip
# TypeScript and @types/* (devDependencies). Clear it for install.
unset NODE_ENV
npm ci
export NODE_ENV=production

npm run build -w @aisecurity/ui
npm run build -w @aisecurity/web
