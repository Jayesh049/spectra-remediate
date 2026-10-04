#!/usr/bin/env bash
# Stamp the marketing hero with the live console URL, then publish site/.
set -euo pipefail
cd "$(dirname "$0")/../.."

APP_ORIGIN="${SPECTRA_APP_ORIGIN:-https://spectra-web.onrender.com}"
APP_ORIGIN="${APP_ORIGIN%/}"

cat > site/config.js <<EOF
/**
 * Injected at Render build time by scripts/render/build-site.sh.
 * SPECTRA_APP_ORIGIN overrides this when set in the Blueprint.
 */
(function (global) {
  'use strict';
  var origin =
    (global.SPECTRA_APP_ORIGIN && String(global.SPECTRA_APP_ORIGIN).replace(/\\/\$/, '')) ||
    '${APP_ORIGIN}';
  global.SPECTRA_APP_ENTRY = origin + '/login?next=' + encodeURIComponent('/remediate');
  global.SPECTRA_APP_ORIGIN = origin;
})(typeof window !== 'undefined' ? window : globalThis);
EOF

echo "site config → console at ${APP_ORIGIN}"
