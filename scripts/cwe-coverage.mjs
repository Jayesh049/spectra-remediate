/**
 * Generates the CWE Top 25 (2025) coverage table directly from buildCatalogue() so README.md
 * stays reproducible and never goes out of sync with rules/targets.ts.
 *
 * Run: node --import tsx scripts/cwe-coverage.mjs
 */
import { buildCatalogue } from '../apps/api/src/services/scan/catalogue.ts';

const STATE_LABEL = {
  covered: 'Covered',
  partial: 'Partly covered',
  planned: 'Planned',
  elsewhere: 'Handled elsewhere',
  not_applicable: 'N/A (managed memory)',
};

const cat = buildCatalogue();
const rows = cat.targets.filter((t) => t.list === 'CWE Top 25 (2025)');

const lines = [
  '| Rank | CWE | Weakness | Status | Evidence / Notes |',
  '|---:|---|---|---|---|',
];

rows.forEach((t, idx) => {
  const rank = idx + 1;
  const status = STATE_LABEL[t.state] ?? t.state;
  let notes = '';
  if (t.state === 'not_applicable') {
    notes = t.notApplicable ?? 'Managed memory runtime';
  } else if (t.state === 'elsewhere') {
    notes = t.elsewhere?.how ?? 'Checked at runtime';
  } else {
    const parts = [];
    if (t.rules.length) parts.push(`${t.rules.length} code/template/SQL rule(s)`);
    if (t.scanners.length) parts.push(`scanners: ${t.scanners.join(', ')}`);
    if (t.technologies.length) parts.push(`stacks: ${t.technologies.join(', ')}`);
    if (t.planned.length) parts.push(`planned gaps: ${t.planned.map((p) => `${p.technology} (wave ${p.wave})`).join(', ')}`);
    if (t.elsewhere) parts.push(t.elsewhere.how);
    notes = parts.join('; ');
  }
  lines.push(`| ${rank} | ${t.code} | ${t.name} | ${status} | ${notes.replace(/\|/g, '\\|')} |`);
});

console.log(lines.join('\n'));
