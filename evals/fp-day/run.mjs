/**
 * Phase 3 eng FP proxy — AttackLab benign cases must produce 0 detector hits.
 * Maps to “&lt;1 FP/app/day” as a labelled eng floor only (not production telemetry).
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '../..');
const fixturePath = path.join(root, 'labs', 'AttackLab', 'fixtures', 'labelled-routes.json');
const doc = JSON.parse(fs.readFileSync(fixturePath, 'utf8'));
const cases = Array.isArray(doc.cases) ? doc.cases : [];

const { detectEvents } = await import(
  pathToFileURL(path.join(root, 'apps/api/src/services/edgemap/detectors.ts')).href
);

function expandEvents(c) {
  const expanded = [];
  const baseTs = Date.now();
  let offset = 0;
  for (const e of c.events ?? []) {
    const step = e.tsStepMs ?? 1;
    for (let i = 0; i < e.count; i += 1) {
      expanded.push({
        method: e.method,
        path: e.path,
        status: e.status,
        ua: e.ua,
        ip: e.ip,
        ts: baseTs - offset,
      });
      offset += step;
    }
  }
  return expanded;
}

// Strict: only explicitly benign-labelled cases for FP floor.
const fpCases = cases.filter((c) => c.label === 'benign' || c.id === 'lab-benign-no-detectors');
if (fpCases.length < 2) {
  console.error('fp-day eval needs ≥2 benign AttackLab cases');
  process.exit(1);
}

let falsePositives = 0;
const rows = [];
for (const c of fpCases) {
  const hits = detectEvents(expandEvents(c), c.authBurst);
  const fp = hits.length;
  falsePositives += fp;
  rows.push({ id: c.id, hits: hits.map((h) => h.ruleId), fp });
}

const report = {
  id: 'T-P3-FP-labelled',
  benignCases: fpCases.length,
  falsePositives,
  threshold: 0,
  exitClaim: false,
  engFloorMet: falsePositives === 0,
  rows,
  note: 'Labelled benign FP floor only — production &lt;1 FP/app/day remains partner/telemetry.',
};

console.log(JSON.stringify(report, null, 2));
if (falsePositives > 0) {
  console.error(`fp-day eval failed: ${falsePositives} false positives on labelled benign`);
  process.exit(1);
}
console.log('Phase 3 labelled FP floor ok (0 FP on AttackLab benign; production FP/day still open)');
