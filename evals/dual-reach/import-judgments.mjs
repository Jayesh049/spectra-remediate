/**
 * Merge filled worksheet judgment-template.json files into pairs.json.
 * Never invents labels — incomplete templates are skipped.
 * Does not invent filed ops evidence; Phase 2 Built via scorecard. Run `npm run eval:dual-reach` after import.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const pairsPath = path.join(root, 'pairs.json');
const worksheetsRoot = process.env.SPECTRA_DUAL_WORKSHEETS
  ? path.resolve(process.env.SPECTRA_DUAL_WORKSHEETS)
  : path.join(root, 'out', 'worksheets');
const dryRun = process.argv.includes('--dry-run');
const ALLOWED = new Set(['reachable', 'not_reachable', 'unknown']);

if (!fs.existsSync(worksheetsRoot)) {
  console.error(
    'import-judgments: no worksheets — run `npm run eval:dual-reach:worksheets` and fill judgment-template.json first',
  );
  process.exit(1);
}

const data = JSON.parse(fs.readFileSync(pairsPath, 'utf8'));
const pairs = Array.isArray(data.pairs) ? data.pairs : [];
const bySlot = new Map(pairs.map((r) => [r.slot, r]));

function labelOk(j) {
  return j && typeof j.id === 'string' && j.id.trim().length > 0 && ALLOWED.has(j.label);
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
  if (!labelOk(tpl.reviewerA) || !labelOk(tpl.reviewerB)) {
    skipped += 1;
    continue;
  }
  if (tpl.reviewerA.id.trim() === tpl.reviewerB.id.trim()) {
    errors.push(`${dir}: reviewerA and reviewerB must be distinct`);
    continue;
  }
  if (tpl.caseId && tpl.caseId !== row.caseId) {
    errors.push(`${dir}: caseId ${tpl.caseId} ≠ pairs slot caseId ${row.caseId}`);
    continue;
  }
  imported += 1;
  if (dryRun) continue;
  row.status = 'reviewed';
  row.reviewerA = { id: tpl.reviewerA.id.trim(), label: tpl.reviewerA.label };
  row.reviewerB = { id: tpl.reviewerB.id.trim(), label: tpl.reviewerB.label };
  if (typeof tpl.notes === 'string') row.notes = tpl.notes;
}

if (errors.length) {
  console.error(JSON.stringify({ id: 'eval:dual-reach:import', ok: false, errors }, null, 2));
  process.exit(1);
}

if (!dryRun && imported > 0) {
  fs.writeFileSync(pairsPath, JSON.stringify(data, null, 2) + '\n');
}

const pending = pairs.filter((r) => r.status === 'pending').length;
console.log(
  JSON.stringify(
    {
      id: 'eval:dual-reach:import',
      dryRun,
      imported,
      skippedIncomplete: skipped,
      pending,
      pairsPath: dryRun ? '(unchanged)' : path.relative(process.cwd(), pairsPath).replace(/\\/g, '/'),
      note: 'Import never invents labels. Run npm run eval:dual-reach for exitClaim. Built via waiver; diligence only.',
      exitClaim: false,
    },
    null,
    2,
  ),
);
