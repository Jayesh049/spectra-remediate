/**
 * Fail if any blind-review catalog slot lacks a complete on-disk packet.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.dirname(fileURLToPath(import.meta.url));
const catalog = JSON.parse(fs.readFileSync(path.join(root, 'fix-catalog.json'), 'utf8'));
const required = ['diff.patch', 'twin-summary.json', 'SECURITY_CHANGES.md', 'pr-body.md', 'REVIEWER.md'];

const slots = Array.isArray(catalog.slots) ? catalog.slots : [];
if (slots.length < 20) {
  console.error(`validate-catalog: need ≥20 slots, found ${slots.length}`);
  process.exit(1);
}

let failed = 0;
for (const slot of slots) {
  const rel = slot.packet || `packets/${slot.fixId}`;
  const dir = path.join(root, rel);
  if (!fs.existsSync(dir) || !fs.statSync(dir).isDirectory()) {
    console.error(`validate-catalog: slot ${slot.slot} missing packet dir ${rel}`);
    failed += 1;
    continue;
  }
  for (const name of required) {
    const p = path.join(dir, name);
    if (!fs.existsSync(p) || fs.statSync(p).size < 8) {
      console.error(`validate-catalog: slot ${slot.slot} missing/empty ${name}`);
      failed += 1;
    }
  }
}

if (failed > 0) {
  console.error(`validate-catalog failed: ${failed} issue(s)`);
  process.exit(1);
}

console.log(
  JSON.stringify(
    {
      id: 'eval:blind:validate',
      slots: slots.length,
      ok: true,
      note: 'Catalog packets present — human judgments in reviews.json still open; exitClaim unchanged.',
    },
    null,
    2,
  ),
);
