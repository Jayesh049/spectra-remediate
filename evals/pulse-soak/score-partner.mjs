/**
 * Score partner-filled Phase 3 soak / collector / FP measurements.
 * Incomplete → exit 0, exitClaim false.
 * Complete + thresholds met → exitClaim true (still does not flip Phase 3 badge).
 * Complete + below thresholds → exit 1.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const file = process.argv[2]
  ? path.resolve(process.argv[2])
  : path.join(__dirname, 'partner-measurements.json');

function writeMissingMd(title, missing, exitClaim) {
  const lines = [
    `# ${title}`,
    '',
    `complete: **${missing.length === 0}** · exitClaim: **${exitClaim === true}**`,
    '',
    'Does not invent soak/collector/FP numbers. Phase 3 is Built via waiver; fill for diligence only.',
    '',
  ];
  if (missing.length) {
    lines.push('## Missing', '');
    for (const m of missing) lines.push(`- [ ] \`${m}\``);
    lines.push('');
  } else {
    lines.push('All measurement fields filled (thresholds scored separately).', '');
  }
  lines.push('```bash', 'npm run eval:pulse-soak:partner', '```', '');
  fs.writeFileSync(path.join(__dirname, 'MISSING.md'), lines.join('\n'));
}

if (!fs.existsSync(file)) {
  writeMissingMd('Phase 3 pulse soak', ['partner-measurements.json (copy partner-template.json)'], false);
  console.log(
    JSON.stringify(
      {
        id: 'T-P3-SOAK-partner',
        complete: false,
        exitClaim: false,
        missingMd: 'evals/pulse-soak/MISSING.md',
        note: `No partner file at ${path.relative(process.cwd(), file)} — copy partner-template.json to partner-measurements.json and fill live soak/collector/FP fields.`,
      },
      null,
      2,
    ),
  );
  process.exit(0);
}

const data = JSON.parse(fs.readFileSync(file, 'utf8'));
const thr = data.thresholds ?? {};
const epsMin = typeof thr.sustainedEps === 'number' ? thr.sustainedEps : 5000;
const durMin = typeof thr.durationMin === 'number' ? thr.durationMin : 10;
const p99Max = typeof thr.p99DetectionSec === 'number' ? thr.p99DetectionSec : 60;
const fpMax = typeof thr.maxFpPerAppDay === 'number' ? thr.maxFpPerAppDay : 1;

const env = data.environment ?? {};
const collector = data.collector ?? {};
const soak = data.soak ?? {};
const fpDay = data.fpDay ?? {};
const signOff = data.signOff ?? {};

const missing = [];
for (const [k, v] of Object.entries({
  'environment.dateUtc': env.dateUtc,
  'environment.partnerOrTenantId': env.partnerOrTenantId,
  'environment.clickhouseHost': env.clickhouseHost,
  'environment.collectorType': env.collectorType,
  'signOff.partner': signOff.partner,
  'signOff.dateUtc': signOff.dateUtc,
})) {
  if (typeof v !== 'string' || !v.trim()) missing.push(k);
}

for (const [k, v] of Object.entries({
  'collector.ingestOk': collector.ingestOk,
  'collector.authRevoked401Ok': collector.authRevoked401Ok,
  'collector.privacyStripOk': collector.privacyStripOk,
  'collector.edgemapSampleOk': collector.edgemapSampleOk,
})) {
  if (v !== true) missing.push(k);
}

for (const [k, v] of Object.entries({
  'soak.sustainedEps': soak.sustainedEps,
  'soak.durationMin': soak.durationMin,
  'soak.p99DetectionSec': soak.p99DetectionSec,
})) {
  if (typeof v !== 'number' || !(v >= 0)) missing.push(k);
}

const apps = Array.isArray(fpDay.apps) ? fpDay.apps : [];
const filledApps = apps.filter(
  (a) =>
    a &&
    typeof a.app === 'string' &&
    a.app.trim() &&
    typeof a.fpPerAppDay === 'number' &&
    typeof a.daysObserved === 'number' &&
    a.daysObserved > 0,
);
if (filledApps.length < 1) missing.push('fpDay.apps[0]');

const complete = missing.length === 0;
const soakOk =
  complete &&
  soak.sustainedEps >= epsMin &&
  soak.durationMin >= durMin &&
  soak.p99DetectionSec <= p99Max;
const fpOk = complete && filledApps.every((a) => a.fpPerAppDay <= fpMax);
const exitClaim = complete && soakOk && fpOk;

const report = {
  id: data.id ?? 'T-P3-SOAK-partner',
  complete,
  exitClaim,
  missing: complete ? [] : missing,
  soak: {
    sustainedEps: soak.sustainedEps ?? null,
    durationMin: soak.durationMin ?? null,
    p99DetectionSec: soak.p99DetectionSec ?? null,
    ok: complete ? soakOk : false,
  },
  collectorOk: complete,
  fpDay: {
    apps: filledApps.length,
    maxFpPerAppDay: filledApps.length
      ? Math.max(...filledApps.map((a) => a.fpPerAppDay))
      : null,
    ok: complete ? fpOk : false,
  },
  thresholds: { sustainedEps: epsMin, durationMin: durMin, p99DetectionSec: p99Max, maxFpPerAppDay: fpMax },
  note: complete
    ? exitClaim
      ? 'Partner soak + collector + FP/day exitClaim true — diligence only (Built via waiver 2026-12-06).'
      : !soakOk
        ? 'Measurements complete but soak thresholds not met — exitClaim false.'
        : 'Measurements complete but FP/app/day above threshold — exitClaim false.'
    : 'Partner soak measurements incomplete — eng L1/L2-local and eval:fp-day are separate; exitClaim false.',
};

writeMissingMd('Phase 3 pulse soak', complete ? [] : missing, exitClaim);
report.missingMd = 'evals/pulse-soak/MISSING.md';

console.log(JSON.stringify(report, null, 2));
if (complete && !exitClaim) {
  console.error('partner soak failed thresholds or FP/day');
  process.exit(1);
}
console.log(
  exitClaim
    ? 'Partner soak gate met (Built via waiver; diligence still recommended)'
    : 'Partner soak harness ok (incomplete or waiting; exitClaim false)',
);
