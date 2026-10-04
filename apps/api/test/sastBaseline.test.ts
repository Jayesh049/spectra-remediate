import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { runSastScan } from '../src/services/scanner';
import { detectStack, walkFiles } from '../src/services/stack';

const repo = path.resolve(__dirname, '../../..');

/**
 * The rule tables moved into services/rules/vulnerabilityRules.ts. The legacy
 * scan route must behave exactly as before, so its output is compared against
 * a snapshot captured before that refactor.
 */
test('legacy runSastScan output is byte-identical to the pre-refactor baseline', () => {
  const baseline = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures/sast-baseline.json'), 'utf8'));
  for (const [sampleName, expected] of Object.entries(baseline)) {
    const files = walkFiles(path.join(repo, 'samples', sampleName));
    const stack = detectStack(files);
    assert.deepEqual({ stack, findings: runSastScan(files, stack) }, expected, sampleName);
  }
});
