/**
 * Report which blind worksheets are ready to import vs still incomplete.
 * Never invents judgments / never flips exitClaim.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const worksheetsRoot = process.env.SPECTRA_BLIND_WORKSHEETS
  ? path.resolve(process.env.SPECTRA_BLIND_WORKSHEETS)
  : path.join(root, 'out', 'worksheets');
const reviewsPath = path.join(root, 'reviews.json');

function judgmentOk(j) {
  return (
    j &&
    typeof j.id === 'string' &&
    j.id.trim().length > 0 &&
    typeof j.mergeableWithoutChanges === 'boolean'
  );
}

const reviews = readReviews();
const bySlot = new Map((reviews.reviews ?? []).map((r) => [r.slot, r]));

const ready = [];
const incomplete = [];
const missingWorksheets = !fs.existsSync(worksheetsRoot);

if (!missingWorksheets) {
  for (const dir of fs.readdirSync(worksheetsRoot).sort()) {
    const templatePath = path.join(worksheetsRoot, dir, 'judgment-template.json');
    if (!fs.existsSync(templatePath)) continue;
    let tpl;
    try {
      tpl = JSON.parse(fs.readFileSync(templatePath, 'utf8'));
    } catch {
      incomplete.push({ dir, reason: 'invalid JSON' });
      continue;
    }
    const slot = Number(tpl.slot);
    if (!bySlot.has(slot)) {
      incomplete.push({ dir, slot, reason: 'unknown slot' });
      continue;
    }
    if (!judgmentOk(tpl.reviewerA) || !judgmentOk(tpl.reviewerB)) {
      incomplete.push({ dir, slot, reason: 'needs both reviewer ids + boolean mergeable' });
      continue;
    }
    if (tpl.reviewerA.id.trim() === tpl.reviewerB.id.trim()) {
      incomplete.push({ dir, slot, reason: 'reviewers must be distinct' });
      continue;
    }
    ready.push({ dir, slot, fixId: tpl.fixId });
  }
}

const reviewedInFile = (reviews.reviews ?? []).filter((r) => r.status === 'reviewed').length;
const pendingInFile = (reviews.reviews ?? []).filter((r) => r.status === 'pending').length;

const report = {
  id: 'eval:blind:progress',
  worksheetsPresent: !missingWorksheets,
  readyToImport: ready.length,
  incompleteTemplates: incomplete.length,
  reviewsFile: { reviewed: reviewedInFile, pending: pendingInFile, total: (reviews.reviews ?? []).length },
  readySlots: ready.map((r) => r.slot),
  incomplete: incomplete.slice(0, 20),
  next:
    missingWorksheets
      ? 'npm run eval:blind:worksheets'
      : ready.length > 0
        ? 'npm run eval:blind:import && npm run eval:blind'
        : 'Fill judgment-template.json in evals/blind-review/out/worksheets/slot-*/',
  exitClaim: false,
  note: 'Progress only — does not invent judgments; Phase 2 Built via waiver; partnerExitClaim stays false.',
};

if (!missingWorksheets) {
  const lines = [
    '# Blind-review progress',
    '',
    `readyToImport: **${ready.length}** · incomplete: **${incomplete.length}** · reviews.json pending: **${pendingInFile}**`,
    '',
    'Does not invent judgments. `exitClaim` stays false here.',
    '',
  ];
  if (ready.length) {
    lines.push('## Ready to import', '');
    for (const r of ready) lines.push(`- [x] slot ${r.slot} \`${r.dir}/\``);
    lines.push('');
  }
  if (incomplete.length) {
    lines.push('## Incomplete', '');
    for (const row of incomplete) {
      lines.push(`- [ ] \`${row.dir}/\` — ${row.reason}`);
    }
    lines.push('');
  }
  lines.push('```bash', 'npm run eval:blind:import && npm run eval:blind', '```', '');
  fs.writeFileSync(path.join(worksheetsRoot, 'PROGRESS.md'), lines.join('\n'));
  report.progressMd = 'evals/blind-review/out/worksheets/PROGRESS.md';
}

console.log(JSON.stringify(report, null, 2));
process.exit(0);

function readReviews() {
  if (!fs.existsSync(reviewsPath)) return { reviews: [] };
  return JSON.parse(fs.readFileSync(reviewsPath, 'utf8'));
}
