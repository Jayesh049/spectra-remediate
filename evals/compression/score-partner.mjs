/**
 * Score partner-filled compression measurements.
 * Incomplete → exit 0, exitClaim false.
 * Complete + ratio ≥ threshold → exitClaim true (still does not invent letter / flip diligence).
 * Complete + below threshold → exit 1.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const file = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, 'partner-measurements.json');

function writeMissingMd(missing, exitClaim) {
  const lines = [
    '# Phase 4 partner compression',
    '',
    `complete: **${missing.length === 0}** · exitClaim: **${exitClaim === true}**`,
    '',
    'Does not invent partner ratios or letters. Phase 4 is Built via waiver; fill for diligence only.',
    '',
  ];
  if (missing.length) {
    lines.push('## Missing', '');
    for (const m of missing) lines.push(`- [ ] \`${m}\``);
    lines.push('');
  } else {
    lines.push('All compression measurement fields filled.', '');
  }
  lines.push('```bash', 'npm run eval:compression:partner', '```', '');
  fs.writeFileSync(path.join(__dirname, 'MISSING.md'), lines.join('\n'));
}

if (!fs.existsSync(file)) {
  writeMissingMd(['partner-measurements.json (copy partner-template.json)'], false);
  console.log(
    JSON.stringify(
      {
        id: 'T-P4-COMP-partner',
        complete: false,
        exitClaim: false,
        missingMd: 'evals/compression/MISSING.md',
        note: `No partner file at ${path.relative(process.cwd(), file)} — copy partner-template.json to partner-measurements.json and fill measuredCounts.`,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const data = JSON.parse(fs.readFileSync(file, 'utf8'));
const threshold = typeof data.threshold === 'number' ? data.threshold : 10;
const alerts = data.measuredCounts?.alerts;
const incidents = data.measuredCounts?.incidents;
const missing = [];
if (typeof alerts !== 'number' || alerts <= 0) missing.push('measuredCounts.alerts');
if (typeof incidents !== 'number' || incidents <= 0) missing.push('measuredCounts.incidents');
if (!data.partner?.name) missing.push('partner.name');
if (!data.signOff?.partner) missing.push('signOff.partner');
if (!data.signOff?.dateUtc) missing.push('signOff.dateUtc');

const complete = missing.length === 0;
const ratio = complete ? alerts / incidents : null;
const exitClaim = complete && ratio !== null && ratio >= threshold;

const report = {
  id: data.id ?? 'T-P4-COMP-partner',
  alerts: typeof alerts === 'number' ? alerts : null,
  incidents: typeof incidents === 'number' ? incidents : null,
  alertsPerIncident: ratio,
  threshold,
  complete,
  exitClaim,
  missing: complete ? [] : missing,
  note: complete
    ? exitClaim
      ? 'Partner compression ≥ threshold — diligence only (time-saved letter / 10M walk still recommended).'
      : 'Partner measurements complete but below ≥10:1 — partner compression diligence not met.'
    : 'Partner measurements incomplete — eng synthetic floor (eval:compression) is separate; exitClaim false.',
};

writeMissingMd(complete ? [] : missing, exitClaim);
report.missingMd = 'evals/compression/MISSING.md';

console.log(JSON.stringify(report, null, 2));
if (complete && !exitClaim) {
  console.error(`partner compression failed: ratio ${ratio} < ${threshold}`);
  process.exit(1);
}
console.log(
  exitClaim
    ? 'Partner compression gate met (Built via waiver; diligence letter/10M still recommended)'
    : 'Partner compression harness ok (incomplete or waiting; exitClaim false)',
);
