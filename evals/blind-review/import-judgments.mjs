/**
 * Merge filled worksheet judgment-template.json files into reviews.json.
 * Never invents judgments — incomplete templates are skipped.
 * Does not invent filed ops evidence; Phase 2 Built via scorecard. Run `npm run eval:blind` after import.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const reviewsPath = path.join(root, 'reviews.json');
const worksheetsRoot = process.env.SPECTRA_BLIND_WORKSHEETS
  ? path.resolve(process.env.SPECTRA_BLIND_WORKSHEETS)
  : path.join(root, 'out', 'worksheets');
const dryRun = process.argv.includes('--dry-run');

if (!fs.existsSync(worksheetsRoot)) {
  console.error(
    'import-judgments: no worksheets — run `npm run eval:blind:worksheets` and fill judgment-template.json first',
  );
  process.exit(1);
}

const data = JSON.parse(fs.readFileSync(reviewsPath, 'utf8'));
const reviews = Array.isArray(data.reviews) ? data.reviews : [];
const bySlot = new Map(reviews.map((r) => [r.slot, r]));

function judgmentOk(j) {
  return (
    j &&
    typeof j.id === 'string' &&
    j.id.trim().length > 0 &&
    typeof j.mergeableWithoutChanges === 'boolean'
  );
}

let imported = 0;
let skipped = 0;
const errors = [];

for (const dir of fs.readdirSync(worksheetsRoot)) {
  const templatePath = path.join(worksheetsRoot, dir, 'judgment-template.json');
  if (!fs.existsSync(templatePath)) continue;
  let tpl;
  try {
    tpl = JSON.parse(fs.readFileSync(templatePath, 'utf8'));
  } catch (err) {
    errors.push(`${dir}: invalid JSON (${err instanceof Error ? err.message : err})`);
    continue;
  }
  const slot = Number(tpl.slot);
  const row = bySlot.get(slot);
  if (!row) {
    errors.push(`${dir}: unknown slot ${slot}`);
    continue;
  }
  if (!judgmentOk(tpl.reviewerA) || !judgmentOk(tpl.reviewerB)) {
    skipped += 1;
    continue;
  }
  if (tpl.reviewerA.id.trim() === tpl.reviewerB.id.trim()) {
    errors.push(`${dir}: reviewerA and reviewerB must be distinct`);
    continue;
  }
  if (tpl.fixId && tpl.fixId !== row.fixId) {
    errors.push(`${dir}: fixId ${tpl.fixId} ≠ reviews slot fixId ${row.fixId}`);
    continue;
  }
  imported += 1;
  if (dryRun) continue;
  row.status = 'reviewed';
  row.reviewerA = {
    id: tpl.reviewerA.id.trim(),
    mergeableWithoutChanges: tpl.reviewerA.mergeableWithoutChanges,
  };
  row.reviewerB = {
    id: tpl.reviewerB.id.trim(),
    mergeableWithoutChanges: tpl.reviewerB.mergeableWithoutChanges,
  };
  if (typeof tpl.notes === 'string') row.notes = tpl.notes;
}

if (errors.length) {
  console.error(JSON.stringify({ id: 'eval:blind:import', ok: false, errors }, null, 2));
  process.exit(1);
}

if (!dryRun && imported > 0) {
  fs.writeFileSync(reviewsPath, JSON.stringify(data, null, 2) + '\n');
}

const pending = reviews.filter((r) => r.status === 'pending').length;
console.log(
  JSON.stringify(
    {
      id: 'eval:blind:import',
      dryRun,
      imported,
      skippedIncomplete: skipped,
      pending,
      reviewsPath: dryRun ? '(unchanged)' : path.relative(process.cwd(), reviewsPath).replace(/\\/g, '/'),
      note: 'Import never invents judgments. Run npm run eval:blind for exitClaim. Built via waiver; diligence only.',
      exitClaim: false,
    },
    null,
    2,
  ),
);
