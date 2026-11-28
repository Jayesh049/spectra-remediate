const he = require('he');
const path = require('path');
const mysql = require('mysql');

// An escaper that calls a library the scanner already knows: HTML only.
function escapeHtml(s) {
  return he.encode(String(s));
}

// A hand-written entity table: HTML only.
function esc(input) {
  return input.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// A strict validator: anchored pattern, throws otherwise. Safe for every sink class.
function assertId(id) {
  if (!/^[0-9]{1,10}$/.test(id)) {
    throw new Error('bad id');
  }
  return id;
}

// Leaky: the short branch returns the input raw.
function cleanName(name) {
  if (name.length > 64) {
    return name.slice(0, 64);
  }
  return name;
}

// Leaky through a ternary arm.
function maybe(s) {
  return ok(s) ? s : '';
}

// Rejects by a call that ends the request, then returns the raw input: guarded.
function requireSlug(slug, res) {
  if (!/^[a-z0-9-]+$/.test(slug)) {
    res.status(400).send('bad slug');
    return '';
  }
  return slug;
}

// The file name only: path.
function safeName(p) {
  return path.basename(p);
}

// Trims and lowercases: nothing is made safe.
function lower(s) {
  return s.trim().toLowerCase();
}

// SQL quoting through the driver.
function quoteSql(v) {
  return mysql.escape(v);
}

// An allow-list: strict for every class.
const ALLOWED = new Set(['asc', 'desc']);
function sortDir(d) {
  if (!ALLOWED.has(d)) {
    throw new Error('bad direction');
  }
  return d;
}

// Builds SQL from the input: a negative signal, and leaky besides.
function whereClause(col) {
  return "WHERE name = '" + col + "'";
}

module.exports = { escapeHtml, esc, assertId, cleanName, maybe, requireSlug, safeName, lower, quoteSql, sortDir, whereClause };
