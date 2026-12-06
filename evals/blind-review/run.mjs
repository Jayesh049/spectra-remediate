/**
 * WP-A4.6 / Phase 2 blind-review scorer.
 * Incomplete reviews → exit 0 with exitClaim false (honest).
 * Complete + rate ≥ threshold → exitClaim true.
 * Complete + rate < threshold → exit 1.
 */
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const file = path.join(__dirname, 'reviews.json');
const data = JSON.parse(fs.readFileSync(file, 'utf8'));

const threshold = typeof data.threshold === 'number' ? data.threshold : 0.8;
const required = typeof data.requiredReviews === 'number' ? data.requiredReviews : 20;
const reviews = Array.isArray(data.reviews) ? data.reviews : [];

if (reviews.length < required) {
  console.error(`blind-review: need ${required} slots, found ${reviews.length}`);
  process.exit(1);
}

function judgmentOk(j) {
  return j && typeof j.id === 'string' && j.id.length > 0 && typeof j.mergeableWithoutChanges === 'boolean';
}

const reviewed = [];
for (const row of reviews) {
  if (row.status === 'pending') continue;
  if (row.status !== 'reviewed') {
    console.error(`blind-review: slot ${row.slot} has invalid status ${row.status}`);
    process.exit(1);
  }
  if (typeof row.fixId !== 'string' || !row.fixId) {
    console.error(`blind-review: slot ${row.slot} reviewed without fixId`);
    process.exit(1);
  }
  if (!judgmentOk(row.reviewerA) || !judgmentOk(row.reviewerB)) {
    console.error(`blind-review: slot ${row.slot} needs two reviewer judgments`);
    process.exit(1);
  }
  if (row.reviewerA.id === row.reviewerB.id) {
    console.error(`blind-review: slot ${row.slot} needs two distinct reviewers`);
    process.exit(1);
  }
  // Mergeable only if BOTH reviewers say yes (conservative for exit gate).
  const mergeable = row.reviewerA.mergeableWithoutChanges && row.reviewerB.mergeableWithoutChanges;
  reviewed.push({ slot: row.slot, fixId: row.fixId, mergeable });
}

const complete = reviewed.length >= required;
const mergeableCount = reviewed.filter((r) => r.mergeable).length;
const rate = reviewed.length ? mergeableCount / reviewed.length : null;
const exitClaim = complete && rate !== null && rate >= threshold;

const report = {
  id: data.id ?? 'WP-A4.6',
  required,
  reviewed: reviewed.length,
  pending: reviews.length - reviewed.length,
  mergeableCount,
  rate,
  threshold,
  complete,
  exitClaim,
  note: complete
    ? exitClaim
      ? 'Blind review gate met (≥80% dual-agree mergeable).'
      : 'Blind review complete but below threshold — Phase 2 exit not met.'
    : 'Blind review incomplete — eng harness ready; human judgments still open. Phase 2 Built via waiver; partnerExitClaim stays false.',
};

console.log(JSON.stringify(report, null, 2));

if (complete && !exitClaim) {
  console.error(`blind-review failed: rate ${rate} < ${threshold}`);
  process.exit(1);
}

console.log(
  exitClaim
    ? 'WP-A4.6 blind review ok (exitClaim true)'
    : `WP-A4.6 blind review harness ok (incomplete ${reviewed.length}/${required}; exitClaim false)`,
);
