/**
 * WP-2.2 human dual-reach scorer (Phase 2).
 * Incomplete → exit 0, exitClaim false (honest).
 * Complete + dual-agree accuracy ≥0.95 + false_not_reachable==0 → exitClaim true.
 * Complete but gate miss → exit 1.
 *
 * "false_not_reachable": engExpected was reachable but both humans labelled not_reachable
 * (human falsely claiming not-reachable when eng says reachable). Conservatively also counts
 * when dual-agree label is not_reachable while engExpected is reachable.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(__dirname, 'pairs.json');
const data = JSON.parse(fs.readFileSync(file, 'utf8'));

const threshold = typeof data.thresholdAccuracy === 'number' ? data.thresholdAccuracy : 0.95;
const required = typeof data.requiredReviews === 'number' ? data.requiredReviews : 20;
const pairs = Array.isArray(data.pairs) ? data.pairs : [];

if (pairs.length < required) {
  console.error(`dual-reach: need ${required} slots, found ${pairs.length}`);
  process.exit(1);
}

const ALLOWED = new Set(['reachable', 'not_reachable', 'unknown']);

function judgmentOk(j) {
  return j && typeof j.id === 'string' && j.id.length > 0 && ALLOWED.has(j.label);
}

const reviewed = [];
for (const row of pairs) {
  if (row.status === 'pending') continue;
  if (row.status !== 'reviewed') {
    console.error(`dual-reach: slot ${row.slot} has invalid status ${row.status}`);
    process.exit(1);
  }
  if (typeof row.caseId !== 'string' || !row.caseId) {
    console.error(`dual-reach: slot ${row.slot} reviewed without caseId`);
    process.exit(1);
  }
  if (!ALLOWED.has(row.engExpected)) {
    console.error(`dual-reach: slot ${row.slot} bad engExpected ${row.engExpected}`);
    process.exit(1);
  }
  if (!judgmentOk(row.reviewerA) || !judgmentOk(row.reviewerB)) {
    console.error(`dual-reach: slot ${row.slot} needs two reviewer labels`);
    process.exit(1);
  }
  if (row.reviewerA.id === row.reviewerB.id) {
    console.error(`dual-reach: slot ${row.slot} needs two distinct reviewers`);
    process.exit(1);
  }
  const agree = row.reviewerA.label === row.reviewerB.label;
  const dualLabel = agree ? row.reviewerA.label : null;
  const matchesEng = agree && dualLabel === row.engExpected;
  const falseNotReachable =
    agree && dualLabel === 'not_reachable' && row.engExpected === 'reachable';
  reviewed.push({
    slot: row.slot,
    caseId: row.caseId,
    engExpected: row.engExpected,
    dualLabel,
    agree,
    matchesEng,
    falseNotReachable,
  });
}

const complete = reviewed.length >= required;
const agreed = reviewed.filter((r) => r.agree);
const correct = agreed.filter((r) => r.matchesEng);
const accuracy = agreed.length ? correct.length / agreed.length : null;
const falseNotReachable = reviewed.filter((r) => r.falseNotReachable).length;
const exitClaim =
  complete &&
  accuracy !== null &&
  accuracy >= threshold &&
  falseNotReachable === 0 &&
  agreed.length === reviewed.length;

const report = {
  id: data.id ?? 'WP-2.2-DUAL-REACH',
  required,
  reviewed: reviewed.length,
  pending: pairs.length - reviewed.length,
  dualAgree: agreed.length,
  correct,
  accuracy,
  threshold,
  falseNotReachable,
  complete,
  exitClaim,
  note: complete
    ? exitClaim
      ? 'Human dual-reach gate met (≥95% dual-agree vs engExpected, false_not_reachable=0).'
      : 'Dual-reach complete but below gate — Phase 2 human reach not met.'
    : 'Dual-reach incomplete — eng harness ready; human judgments still open. Phase 2 Built via waiver; partnerExitClaim stays false.',
};

console.log(JSON.stringify({ ...report, correct: correct.length }, null, 2));

if (complete && !exitClaim) {
  console.error(
    `dual-reach failed: accuracy=${accuracy} threshold=${threshold} false_not_reachable=${falseNotReachable}`,
  );
  process.exit(1);
}

console.log(
  exitClaim
    ? 'WP-2.2 dual-reach ok (exitClaim true)'
    : `WP-2.2 dual-reach harness ok (incomplete ${reviewed.length}/${required}; exitClaim false)`,
);
