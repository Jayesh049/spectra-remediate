#!/usr/bin/env bash
# Thin wrapper — Render uses the .mjs directly (see render.yaml).
set -euo pipefail
cd "$(dirname "$0")/../.."
exec node scripts/render/build-site.mjs
