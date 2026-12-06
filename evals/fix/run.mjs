/**
 * WP-2.6 / WP-2.7 fix eval smoke — decideTwinOutcome + markApplied rules without DB.
 *
 * Loads evals/fix/fixtures.json; fails closed if twinCases empty (no false gate pass).
 * Full worker/sandbox proof: npm run test:phase2 — see fix-attempt-twin.test.ts.
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(__dirname, '../..');
const fixturesPath = path.join(__dirname, 'fixtures.json');

/** @type {{ twinCases?: unknown[]; refuseApplyStates?: string[] }} */
const fixtures = JSON.parse(fs.readFileSync(fixturesPath, 'utf8'));
const cases = fixtures.twinCases;
const refuseStates = fixtures.refuseApplyStates ?? [
  'failed',
  'builds_but_unverified',
  'rejected_guards',
  'queued',
];

if (!Array.isArray(cases) || cases.length === 0) {
  console.error('evals/fix fixtures empty — add twinCases before claiming WP-2.6/2.7 coverage');
  process.exit(1);
}

const shapeOk = cases.every(
  (c) =>
    typeof c.id === 'string' &&
    typeof c.buildOk === 'boolean' &&
    typeof c.benignPass === 'boolean' &&
    typeof c.attackNeutralized === 'boolean' &&
    typeof c.expectOutcome === 'string' &&
    typeof c.canApply === 'boolean',
);
if (!shapeOk) {
  console.error('evals/fix fixtures malformed');
  process.exit(1);
}

// Windows needs file:// URLs for dynamic import of absolute paths.
const { decideTwinOutcome } = await import(
  pathToFileURL(path.join(root, 'apps/api/src/verification/twinRun.ts')).href
);
const { assertCanApply, FixAttemptError } = await import(
  pathToFileURL(path.join(root, 'apps/api/src/services/fixes/fixAttempts.ts')).href
);

function twin(flags) {
  return {
    benignPass: flags.benignPass,
    attackNeutralized: flags.attackNeutralized,
    report: {
      benign: { total: 1, passed: flags.benignPass ? 1 : 0, failures: flags.benignPass ? [] : ['b'] },
      attack: {
        total: 1,
        neutralized: flags.attackNeutralized ? 1 : 0,
        failures: flags.attackNeutralized ? [] : ['a'],
      },
    },
  };
}

const rows = [];
for (const c of cases) {
  const tw = twin({ benignPass: c.benignPass, attackNeutralized: c.attackNeutralized });
  const outcome = decideTwinOutcome({ buildOk: c.buildOk, twin: tw });
  assert.equal(outcome, c.expectOutcome, `${c.id}: expected ${c.expectOutcome}, got ${outcome}`);

  if (c.canApply) {
    assert.doesNotThrow(() => assertCanApply('verified'));
  } else {
    const state = outcome === 'failed' ? 'failed' : 'builds_but_unverified';
    assert.throws(
      () => assertCanApply(state),
      (err) => err instanceof FixAttemptError && err.code === 'not_verified',
    );
  }

  rows.push({
    id: c.id,
    gateIds: c.gateIds,
    outcome,
    canApply: c.canApply,
    ok: true,
  });
}

for (const state of refuseStates) {
  assert.throws(
    () => assertCanApply(state),
    (err) => err instanceof FixAttemptError && err.code === 'not_verified',
    `assertCanApply must refuse ${state}`,
  );
}

console.log(
  JSON.stringify(
    {
      contract: 'decideTwinOutcome + assertCanApply from fixtures.json',
      fullSuite: fixtures.fullSuite ?? { command: 'npm run test:phase2 -w @aisecurity/api' },
      matched: rows.length,
      total: cases.length,
      rows,
    },
    null,
    2,
  ),
);
console.log('evals/fix ok');