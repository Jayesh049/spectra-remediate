// A project's own sanitizers, under names the scanner does not know (its own list has escapeHtml,
// so the fixture avoids that name on purpose).

// An HTML entity table: HTML only.
function esc(input) {
  return String(input).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

// SQL quoting through the driver: SQL only.
function quoteSql(v) {
  return mysql.escape(v);
}

// Leaky: one branch hands the input back raw.
function cleanName(name) {
  if (name.length > 64) {
    return name.slice(0, 64);
  }
  return name;
}

module.exports = { esc, quoteSql, cleanName };
