/**
 * Assert dual-reach case packets exist for every pairs.json slot.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const pairs = JSON.parse(fs.readFileSync(path.join(root, 'pairs.json'), 'utf8'));
const catalogPath = path.join(root, 'case-catalog.json');

if (!fs.existsSync(catalogPath)) {
  console.error('validate-packets: missing case-catalog.json — run npm run eval:dual-reach:generate');
  process.exit(1);
}

const catalog = JSON.parse(fs.readFileSync(catalogPath, 'utf8'));
const byCase = new Map((catalog.slots ?? []).map((s) => [s.caseId, s]));

let failed = 0;
for (const row of pairs.pairs ?? []) {
  const slot = byCase.get(row.caseId);
  if (!slot) {
    console.error(`validate-packets: no catalog entry for ${row.caseId}`);
    failed += 1;
    continue;
  }
  const dir = path.join(root, slot.packet || `packets/${row.caseId}`);
  if (!fs.existsSync(dir)) {
    console.error(`validate-packets: missing ${dir}`);
    failed += 1;
    continue;
  }
  for (const name of ['case-meta.json', 'REVIEWER.md', 'project']) {
    if (!fs.existsSync(path.join(dir, name))) {
      console.error(`validate-packets: ${row.caseId} missing ${name}`);
      failed += 1;
    }
  }
  const meta = JSON.parse(fs.readFileSync(path.join(dir, 'case-meta.json'), 'utf8'));
  if (Object.prototype.hasOwnProperty.call(meta, 'expected') || Object.prototype.hasOwnProperty.call(meta, 'engExpected')) {
    console.error(`validate-packets: ${row.caseId} packet leaks eng expected label`);
    failed += 1;
  }
}

if (failed > 0) {
  console.error(`validate-packets failed: ${failed} issue(s)`);
  process.exit(1);
}

console.log(
  JSON.stringify(
    {
      id: 'eval:dual-reach:validate',
      slots: (pairs.pairs ?? []).length,
      ok: true,
      note: 'Packets present without engExpected leak; human labels in pairs.json still open.',
    },
    null,
    2,
  ),
);
