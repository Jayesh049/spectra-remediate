/**
 * Eng smoke: one filled dual-reach worksheet → import --dry-run.
 * Never writes pairs.json; never sets exitClaim; not partner evidence.
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawnSync } from 'node:child_process';

const root = path.dirname(fileURLToPath(import.meta.url));
const pairsPath = path.join(root, 'pairs.json');
const before = fs.readFileSync(pairsPath, 'utf8');
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'spectra-dual-smoke-'));
const slotDir = path.join(tmp, 'slot-01-REA-01');
fs.mkdirSync(slotDir, { recursive: true });
fs.writeFileSync(
  path.join(slotDir, 'judgment-template.json'),
  JSON.stringify(
    {
      slot: 1,
      caseId: 'REA-01',
      status: 'pending',
      reviewerA: { id: 'smoke-a', label: 'reachable' },
      reviewerB: { id: 'smoke-b', label: 'reachable' },
      notes: 'eng smoke only — not partner evidence',
    },
    null,
    2,
  ) + '\n',
);

const r = spawnSync(process.execPath, [path.join(root, 'import-judgments.mjs'), '--dry-run'], {
  cwd: path.join(root, '../..'),
  encoding: 'utf8',
  env: { ...process.env, SPECTRA_DUAL_WORKSHEETS: tmp },
});

const after = fs.readFileSync(pairsPath, 'utf8');
fs.rmSync(tmp, { recursive: true, force: true });

let parsed = null;
try {
  parsed = JSON.parse((r.stdout || '').trim());
} catch {
  parsed = null;
}

const ok =
  r.status === 0 &&
  before === after &&
  parsed?.dryRun === true &&
  parsed?.imported === 1 &&
  parsed?.pending === 20 &&
  parsed?.exitClaim === false;

const report = {
  id: 'eval:dual-reach:smoke-import',
  ok,
  status: r.status,
  imported: parsed?.imported ?? null,
  dryRun: parsed?.dryRun ?? null,
  pairsUnchanged: before === after,
  exitClaim: false,
  note: 'Eng smoke only — does not invent partner labels; Phase 2 Built via waiver; partnerExitClaim stays false.',
};
console.log(JSON.stringify(report, null, 2));
if (!ok) {
  console.error(r.stderr || r.stdout || 'smoke-import failed');
  process.exit(1);
}
