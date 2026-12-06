/**
 * Phase 3 AttackLab eng eval — labelled detector recall ≥90% with detection latency < 60s.
 * Does not claim FP/day or 5k-eps partner soak.
 */
import fs from 'node:fs';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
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

const attackCases = cases.filter((c) => Array.isArray(c.expectRuleIds) && c.expectRuleIds.length > 0);
if (attackCases.length < 5) {
  console.error('AttackLab needs ≥5 attack cases with expectRuleIds');
  process.exit(1);
}

let hits = 0;
let maxMs = 0;
const rows = [];
for (const c of attackCases) {
  const events = expandEvents(c);
  const t0 = performance.now();
  const detected = detectEvents(events, c.authBurst);
  const ms = performance.now() - t0;
  maxMs = Math.max(maxMs, ms);
  const hitIds = new Set(detected.map((h) => h.ruleId));
  const ok = c.expectRuleIds.every((id) => hitIds.has(id));
  if (ok) hits += 1;
  rows.push({ id: c.id, ok, ms: Math.round(ms * 1000) / 1000, expected: c.expectRuleIds, got: [...hitIds] });
}

const recall = hits / attackCases.length;
const latencyOk = maxMs < 60_000;
const report = {
  id: 'T-P3-ATTACKLAB-eval',
  attacks: attackCases.length,
  hits,
  recall,
  threshold: 0.9,
  maxDetectionMs: Math.round(maxMs * 1000) / 1000,
  latencyBudgetMs: 60_000,
  exitClaim: recall >= 0.9 && latencyOk,
  rows,
  note: 'Labelled AttackLab only — not FP/day or partner 5k-eps soak.',
};

console.log(JSON.stringify(report, null, 2));
if (!report.exitClaim) {
  console.error(`attacklab eval failed: recall=${recall} latencyOk=${latencyOk}`);
  process.exit(1);
}
console.log('Phase 3 AttackLab labelled detection eval ok');
