#!/usr/bin/env bash
# Build the Next.js console (Render Linux).
set -euo pipefail
cd "$(dirname "$0")/../.."

# Render sets NODE_ENV=production for the build, which makes npm skip
# TypeScript and @types/* (devDependencies). Next then fails typecheck.
npm ci --include=dev
npm run build -w @aisecurity/ui
npm run build -w @aisecurity/web
