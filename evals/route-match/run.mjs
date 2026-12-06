/**
 * Phase 3 eng live-route→handler match rate on labelled observations.
 * Gate: accuracy ≥ 0.85. Not a claim of production traffic match SLA.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));
const threshold = typeof fixtures.threshold === 'number' ? fixtures.threshold : 0.85;
const handlers = fixtures.handlers;
const observations = fixtures.observations;

function templateToRegex(template) {
  const parts = String(template)
    .split('/')
    .map((seg) => {
      if (!seg) return '';
      if (seg.startsWith(':') || (seg.startsWith('{') && seg.endsWith('}'))) return '[^/]+';
      return seg.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    });
  return new RegExp(`^${parts.join('/')}$`, 'i');
}

function matches(obs, handler) {
  if (String(obs.method).toUpperCase() !== String(handler.method).toUpperCase()) return false;
  return templateToRegex(handler.path).test(obs.path);
}

function anyHandler(obs) {
  return handlers.some((h) => matches(obs, h));
}

let correct = 0;
const rows = [];
for (const obs of observations) {
  const matched = anyHandler(obs);
  const ok = matched === Boolean(obs.expectMatch);
  if (ok) correct += 1;
  rows.push({ method: obs.method, path: obs.path, expectMatch: obs.expectMatch, matched, ok });
}

const accuracy = correct / observations.length;
const report = {
  id: fixtures.id,
  observations: observations.length,
  correct,
  accuracy,
  threshold,
  exitClaim: accuracy >= threshold,
  rows,
  note: 'Labelled eng route-match only — not live production 85% SLA proof.',
};

console.log(JSON.stringify(report, null, 2));
if (!report.exitClaim) {
  console.error(`route-match eval failed: accuracy ${accuracy} < ${threshold}`);
  process.exit(1);
}
console.log('Phase 3 route-match labelled accuracy ok');
