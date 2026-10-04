/**
 * Where the hero page sends people into the SPECTRA console.
 *
 * Local default: the Next.js app on port 3000.
 * When you publish, set window.SPECTRA_APP_ORIGIN before this file loads,
 * or replace the default below with your live console URL.
 */
(function (global) {
  'use strict';
  var origin =
    (global.SPECTRA_APP_ORIGIN && String(global.SPECTRA_APP_ORIGIN).replace(/\/$/, '')) ||
    'http://localhost:3000';
  // Sign-in first, then open Remediate (the working console).
  global.SPECTRA_APP_ENTRY = origin + '/login?next=' + encodeURIComponent('/remediate');
  global.SPECTRA_APP_ORIGIN = origin;
})(typeof window !== 'undefined' ? window : globalThis);
