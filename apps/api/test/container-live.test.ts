/**
 * The container checks against a real engine (Remediate search, 4 Oct 2026).
 *
 * Everything else about the fix job is tested with a fake engine, so it runs anywhere. This file is
 * the one that proves the real thing works: Podman or Docker actually installs the project's
 * dependencies, starts it, runs the project's own checks, and reports what the application said,
 * before and after the fix. It skips, with the reason, where no engine is installed or running.
 *
 *   npm run test:containers
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { detectEngine, type EngineInfo } from '../src/verification/containerRunner';
import { ContainerRuntimeVerifier, readProjectChecks } from '../src/verification/containerVerifier';
import { detectRunProfile } from '../src/verification/runProfile';

const repo = path.resolve(__dirname, '../../..');

function readTree(dir: string, base = dir, out: Record<string, string> = {}): Record<string, string> {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (!['node_modules', '.git', 'bin', 'obj'].includes(entry.name)) readTree(full, base, out);
    } else out[path.relative(base, full).replace(/\\/g, '/')] = fs.readFileSync(full, 'utf8');
  }
  return out;
}

let engine: EngineInfo | null = null;
let why = '';

before(async () => {
  engine = await detectEngine();
  why = !engine ? 'no container engine is installed here' : !engine.ready ? engine.detail : '';
});

describe('the container checks against a real engine', () => {
  const sample = readTree(path.join(repo, 'samples', 'vulnerable-mern'));
  const file = 'server.js';
  // The fix SPECTRA's own NoSQL pattern makes: the request object is sanitised before it is a filter.
  // The replacements are given as functions on purpose: a replacement *string* would read the `$` in
  // `startsWith('$')` as a back-reference and quietly corrupt the file.
  const helper = [
    'function sanitizeMongoFilter(input) {',
    "  if (!input || typeof input !== 'object') return {};",
    '  const safe = {};',
    '  for (const [key, value] of Object.entries(input)) {',
    "    if (key.startsWith('$')) continue;",
    "    const plain = (v) => v === null || typeof v !== 'object';",
    '    if (Array.isArray(value) ? !value.every(plain) : !plain(value)) continue;',
    '    safe[key] = value;',
    '  }',
    '  return safe;',
    '}',
    '',
    'const app = express();',
  ].join('\n');
  const fixed = sample[file]
    .replace('.find(req.query)', () => '.find(sanitizeMongoFilter(req.query))')
    .replace('const app = express();', () => helper);

  test('the sample fix really is a change to the flagged line, and is valid code', () => {
    assert.notEqual(fixed, sample[file]);
    assert.match(fixed, /sanitizeMongoFilter\(req\.query\)/);
    assert.match(fixed, /function sanitizeMongoFilter\(input\) \{/);
    assert.equal(fixed.split('app.listen(5050);').length, 2, 'the file was not duplicated into itself');
    assert.doesNotThrow(() => new Function(fixed.replace(/require\([^)]*\)/g, '(() => ({ json: () => {}, get: () => {}, use: () => {}, listen: () => {} }))()')), 'the fixed file parses');
  });

  test('the project is built, started and asked, before and after the fix', { timeout: 900_000 }, async (t) => {
    if (why) return t.skip(why);
    const profile = detectRunProfile(sample)!;
    assert.equal(profile.stack, 'node');
    const verifier = new ContainerRuntimeVerifier(engine!, profile);
    const evidence = await verifier.verify({ files: sample, file, fixed, jobId: 'livetest1' });

    const by = (name: string) => evidence.filter((e) => e.check === name);
    const answers = by('app-answers');
    assert.ok(answers.length >= 1);
    assert.equal(answers[0].status, 'passed', `the app answered before and after: ${answers[0].detail}`);

    // This sample ships no tests and no checks of its own, so those must say so, not claim a pass.
    assert.equal(by('project-tests')[0].status, 'not_run');
    assert.equal(by('project-checks')[0].status, 'not_run');
    assert.match(by('project-checks')[0].detail, /spectra\.checks\.json/);

    // What was and was not in force is recorded with the result.
    assert.match(evidence.at(-1)!.detail, /capabilit/i);
  });

  test("a fix that stops the application answering is reported as a failure", { timeout: 900_000 }, async (t) => {
    if (why) return t.skip(why);
    const profile = detectRunProfile(sample)!;
    const broken = `${sample[file]}\nthrow new Error('this fix broke the app');\n`;
    const evidence = await new ContainerRuntimeVerifier(engine!, profile).verify({ files: sample, file, fixed: broken, jobId: 'livetest2' });
    const answers = evidence.filter((e) => e.check === 'app-answers')[0];
    assert.equal(answers.status, 'failed', answers.detail);
    assert.match(answers.detail, /answered before the fix but not after/);
  });

  test("a project's own checks are read from its spectra.checks.json and run against it", { timeout: 900_000 }, async (t) => {
    if (why) return t.skip(why);
    const withChecks = {
      ...sample,
      'spectra.checks.json': JSON.stringify({
        checks: [
          { id: 'health', title: 'The health route answers', kind: 'behaviour', request: { path: '/api/health' }, expect: { status: 200, bodyContains: ['ok'] } },
          { id: 'missing-route', title: 'An unknown route is a 404', kind: 'behaviour', request: { path: '/nope' }, expect: { status: 404 } },
        ],
      }),
    };
    assert.equal(readProjectChecks(withChecks).checks.length, 2);

    const profile = detectRunProfile(withChecks)!;
    const evidence = await new ContainerRuntimeVerifier(engine!, profile).verify({ files: withChecks, file, fixed, jobId: 'livetest3' });
    const checks = evidence.filter((e) => e.check === 'project-checks')[0];
    assert.equal(checks.status, 'passed', checks.detail);
    assert.match(checks.detail, /2 of the project's checks pass|All 2/);
  });
});

after(async () => {
  if (why) console.log(`\n  container checks skipped: ${why}`);
});
