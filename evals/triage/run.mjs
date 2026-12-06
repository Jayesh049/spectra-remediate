/**
 * WP-2.10 triage eval smoke — heuristic path under NullAiProvider.
 * Does not mutate finding status; scores advice only.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { triageFindings } from '@aisecurity/ai-triage';
import { createInnerAiProvider, loadAiConfig } from '@aisecurity/ai-core';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures.json'), 'utf8'));

function brier(predictions) {
  if (!predictions.length) return null;
  return predictions.reduce((acc, p) => acc + (p.confidence - p.realized) ** 2, 0) / predictions.length;
}

const config = loadAiConfig({ ...process.env, AI_PROVIDER: 'null', AI_TRIAGE_ENABLED: 'false' });
const provider = createInnerAiProvider(config);
const metas = await triageFindings(
  fixtures.map(({ expected, ...c }) => c),
  { config, provider },
);

const rows = fixtures.map((f, i) => {
  const meta = metas[i];
  const predictedFp = Boolean(meta?.likelyFalsePositive);
  const realized = f.expected.likelyFalsePositive ? 1 : 0;
  // Confidence that "this is FP" — for TP fixtures realized=0.
  const confidence = predictedFp ? meta.confidence : 1 - meta.confidence;
  return {
    id: f.id,
    predictedFp,
    expectedFp: f.expected.likelyFalsePositive,
    confidence: meta.confidence,
    match: predictedFp === f.expected.likelyFalsePositive,
    brierPart: (confidence - realized) ** 2,
  };
});

const score = brier(
  rows.map((r) => ({
    confidence: r.predictedFp ? r.confidence : 1 - r.confidence,
    realized: r.expectedFp ? 1 : 0,
  })),
);

const matched = rows.filter((r) => r.match).length;
console.log(JSON.stringify({ matched, total: rows.length, brier: score, rows }, null, 2));

if (score == null || score > 0.35) {
  console.error(`WP-2.10 triage eval failed: Brier ${score} > 0.35`);
  process.exit(1);
}
console.log('WP-2.10 triage eval ok');
