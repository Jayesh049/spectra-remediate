/**
 * Copy partner-template.json → partner-measurements.json where missing.
 * Never overwrites an existing measurements file. Never invents values.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

const packs = [
  'evals/phase2-closeout',
  'evals/pulse-soak',
  'evals/compression',
  'evals/agent-adoption',
];

const created = [];
const skipped = [];
const repaired = [];
const missingTemplate = [];

/** Expand blank Phase 2 tenant slots to match template (≥3) without inventing values. */
function repairBlankPhase2Tenants(measurementsPath, templatePath) {
  if (!measurementsPath.replace(/\\/g, '/').includes('phase2-closeout/')) return false;
  let meas;
  let tpl;
  try {
    meas = JSON.parse(fs.readFileSync(measurementsPath, 'utf8'));
    tpl = JSON.parse(fs.readFileSync(templatePath, 'utf8'));
  } catch {
    return false;
  }
  const tplTenants = Array.isArray(tpl.customers?.tenants) ? tpl.customers.tenants : [];
  const measTenants = Array.isArray(meas.customers?.tenants) ? meas.customers.tenants : [];
  if (tplTenants.length < 3) return false;
  const anyFilled = measTenants.some(
    (t) =>
      t &&
      ((typeof t.tenantIdOrName === 'string' && t.tenantIdOrName.trim()) ||
        (typeof t.sinceUtc === 'string' && t.sinceUtc.trim())),
  );
  const payingSet =
    typeof meas.customers?.payingCount === 'number' && meas.customers.payingCount > 0;
  if (anyFilled || payingSet) return false;
  if (measTenants.length >= tplTenants.length) return false;
  meas.customers = meas.customers ?? {};
  meas.customers.tenants = tplTenants.map((t) => ({
    tenantIdOrName: '',
    sinceUtc: '',
    notes: typeof t.notes === 'string' ? '' : '',
  }));
  fs.writeFileSync(measurementsPath, JSON.stringify(meas, null, 2) + '\n');
  return true;
}

for (const rel of packs) {
  const dir = path.join(root, rel);
  const template = path.join(dir, 'partner-template.json');
  const measurements = path.join(dir, 'partner-measurements.json');
  if (!fs.existsSync(template)) {
    missingTemplate.push(rel);
    continue;
  }
  if (fs.existsSync(measurements)) {
    if (repairBlankPhase2Tenants(measurements, template)) repaired.push(rel);
    else skipped.push(rel);
    continue;
  }
  fs.copyFileSync(template, measurements);
  created.push(rel);
}

const report = {
  id: 'eval:partner-templates:init',
  created,
  skippedExisting: skipped,
  repairedBlankTenants: repaired,
  missingTemplate,
  note:
    'Copies blank templates only — does not invent partner judgments, soak numbers, customers, or adoption. May expand blank Phase 2 tenant slots to ≥3. Fill then score with the matching eval:*:partner script.',
  next:
    created.length || skipped.length || repaired.length
      ? 'Fill partner-measurements.json under each pack, then npm run eval:phase2-closeout:partner / eval:pulse-soak:partner / eval:compression:partner / eval:agent-adoption:partner'
      : 'No templates found',
};

console.log(JSON.stringify(report, null, 2));
process.exit(0);
