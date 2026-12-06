/**
 * Report which dual-reach worksheets are ready to import vs still incomplete.
 * Never invents labels / never flips exitClaim.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const worksheetsRoot = process.env.SPECTRA_DUAL_WORKSHEETS
  ? path.resolve(process.env.SPECTRA_DUAL_WORKSHEETS)
  : path.join(root, 'out', 'worksheets');
const pairsPath = path.join(root, 'pairs.json');
const ALLOWED = new Set(['reachable', 'not_reachable', 'unknown']);

function labelOk(j) {
  return j && typeof j.id === 'string' && j.id.trim().length > 0 && ALLOWED.has(j.label);
}

const pairsDoc = fs.existsSync(pairsPath) ? JSON.parse(fs.readFileSync(pairsPath, 'utf8')) : { pairs: [] };
const bySlot = new Map((pairsDoc.pairs ?? []).map((r) => [r.slot, r]));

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
    if (!labelOk(tpl.reviewerA) || !labelOk(tpl.reviewerB)) {
      incomplete.push({ dir, slot, reason: 'needs both reviewer ids + reachable|not_reachable labels' });
      continue;
    }
    if (tpl.reviewerA.id.trim() === tpl.reviewerB.id.trim()) {
      incomplete.push({ dir, slot, reason: 'reviewers must be distinct' });
      continue;
    }
    ready.push({ dir, slot, caseId: tpl.caseId });
  }
}

const reviewedInFile = (pairsDoc.pairs ?? []).filter((r) => r.status === 'reviewed').length;
const pendingInFile = (pairsDoc.pairs ?? []).filter((r) => r.status === 'pending').length;

const report = {
  id: 'eval:dual-reach:progress',
  worksheetsPresent: !missingWorksheets,
  readyToImport: ready.length,
  incompleteTemplates: incomplete.length,
  pairsFile: { reviewed: reviewedInFile, pending: pendingInFile, total: (pairsDoc.pairs ?? []).length },
  readySlots: ready.map((r) => r.slot),
  incomplete: incomplete.slice(0, 20),
  next:
    missingWorksheets
      ? 'npm run eval:dual-reach:worksheets'
      : ready.length > 0
        ? 'npm run eval:dual-reach:import && npm run eval:dual-reach'
        : 'Fill judgment-template.json in evals/dual-reach/out/worksheets/slot-*/',
  exitClaim: false,
  note: 'Progress only — does not invent labels; Phase 2 Built via waiver; partnerExitClaim stays false.',
};

if (!missingWorksheets) {
  const lines = [
    '# Dual-reach progress',
    '',
    `readyToImport: **${ready.length}** · incomplete: **${incomplete.length}** · pairs.json pending: **${pendingInFile}**`,
    '',
    'Does not invent labels. `exitClaim` stays false here.',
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
  lines.push('```bash', 'npm run eval:dual-reach:import && npm run eval:dual-reach', '```', '');
  fs.writeFileSync(path.join(worksheetsRoot, 'PROGRESS.md'), lines.join('\n'));
  report.progressMd = 'evals/dual-reach/out/worksheets/PROGRESS.md';
}

console.log(JSON.stringify(report, null, 2));
process.exit(0);
