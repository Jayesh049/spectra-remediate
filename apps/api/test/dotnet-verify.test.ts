/**
 * Phase 12: the post-fix verification harness, with the .NET SDK replaced by a scripted runner so
 * each decision (gate, sha256, build, regression, re-check, compare) is checked on its own. The real
 * SDK run over the lab is in dotnet-sqli-slice.test.ts.
 */
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, it } from 'node:test';
import { proposeRemediation } from '../src/services/remediation/proposal';
import { scanFiles } from '../src/services/scan/sast';
import type { Remediation } from '../src/security-core';
import { applyGate, compareTests, parseTrx, testCounts, verifyDotnetFix, type CommandRunner, type TestOutcome } from '../src/verification/dotnetBuildVerify';

const LAB = path.join(__dirname, '../../../labs/DotNetSecurityLab');

let sourceRoot: string;
let files: Record<string, string>;
let remediation: Remediation;

function trx(tests: TestOutcome[]): string {
  const results = tests.map((t, i) => `<UnitTestResult executionId="e${i}" testId="t${i}" testName="${t.name.replace(/"/g, '&quot;')}" computerName="x" duration="00:00:00.01" outcome="${t.outcome}" testListId="l" />`).join('\n');
  return `<?xml version="1.0" encoding="utf-8"?>\n<TestRun id="r" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">\n<Results>\n${results}\n</Results>\n</TestRun>\n`;
}

/** A runner that answers like the SDK would, writing TRX files where `dotnet test` was told to. */
function scriptedRunner(script: { build?: number; baseline: TestOutcome[]; after: TestOutcome[]; filtered?: { exit: number; stdout: string } }): { run: CommandRunner; calls: string[][] } {
  const calls: string[][] = [];
  const run: CommandRunner = async (command, args) => {
    calls.push([command, ...args]);
    const ok = { exitCode: 0, stdout: '', stderr: '', durationMs: 5, timedOut: false };
    if (args[0] === 'build') return { ...ok, exitCode: script.build ?? 0, stdout: script.build ? 'Controllers/ProductsController.cs(27,9): error CS1002: ; expected' : 'Build succeeded.' };
    if (args[0] === 'test' && args.includes('--filter')) return { ...ok, exitCode: script.filtered?.exit ?? 0, stdout: script.filtered?.stdout ?? 'Passed! - Failed: 0, Passed: 4, Skipped: 0, Total: 4' };
    if (args[0] === 'test') {
      const dir = args[args.indexOf('--results-directory') + 1];
      const name = /LogFileName=(.+)/.exec(args[args.indexOf('--logger') + 1])![1];
      mkdirSync(dir, { recursive: true });
      const set = name.startsWith('baseline') ? script.baseline : script.after;
      writeFileSync(path.join(dir, name), trx(set));
      return { ...ok, exitCode: set.some((t) => t.outcome === 'Failed') ? 1 : 0 };
    }
    return { ...ok, exitCode: 1, spawnError: `unexpected command ${args.join(' ')}` };
  };
  return { run, calls };
}

const BASE_TESTS: TestOutcome[] = [
  { name: 'Lab.Tests.FunctionalTests.Search_returns_matching_product(twin: Vulnerable)', outcome: 'Passed' },
  { name: 'Lab.Tests.FunctionalTests.Search_returns_matching_product(twin: Secure)', outcome: 'Passed' },
  { name: 'Lab.Tests.SqlInjectionTests.EF_FromSqlRaw_boolean_pair(twin: Vulnerable)', outcome: 'Failed' },
  { name: 'Lab.Tests.SqlInjectionTests.EF_FromSqlRaw_boolean_pair(twin: Secure)', outcome: 'Passed' },
];
const FIXED_TESTS: TestOutcome[] = BASE_TESTS.map((t) => ({ ...t, outcome: 'Passed' }));

const tempRoots: string[] = [];

before(() => {
  // A stand-in repository outside the workspace: the lab's Vulnerable controller under a project dir.
  sourceRoot = mkdtempSync(path.join(os.tmpdir(), 'spectra-verify-src-'));
  tempRoots.push(sourceRoot);
  const projectDir = path.join(sourceRoot, 'app', 'Controllers');
  mkdirSync(projectDir, { recursive: true });
  const controller = readFileSync(path.join(LAB, 'Vulnerable/Controllers/ProductsController.cs'), 'utf8');
  writeFileSync(path.join(projectDir, 'ProductsController.cs'), controller);
  mkdirSync(path.join(sourceRoot, 'app', 'bin'), { recursive: true });
  writeFileSync(path.join(sourceRoot, 'app', 'bin', 'junk.dll'), 'not copied');
  files = { 'Controllers/ProductsController.cs': controller };

  const raw = scanFiles(files).findings.find((f) => f.ruleId.includes('sqli') && f.location.startLine === 27)!;
  remediation = proposeRemediation({
    finding: { id: 'finding-27', ruleId: raw.ruleId, fingerprint: 'fp-27', where: { file: raw.location.path, startLine: 27, endLine: 27 } },
    files,
    source: { ruleId: raw.ruleId, file: raw.location.path, startLine: 27, endLine: 27, startCol: raw.location.startCol, endCol: raw.location.endCol, trace: raw.trace, sink: String(raw.extra?.sink) },
  })!;
  assert.equal(remediation.classification, 'SAFE_TO_AUTOFIX');
});

after(() => {
  for (const dir of tempRoots) rmSync(dir, { recursive: true, force: true });
});

function fingerprintOfSearch(): string {
  // The harness identifies the finding by the scan's fingerprint of the FromSqlRaw call in Search.
  const { staticFindings } = require('../src/verification/dotnetBuildVerify') as typeof import('../src/verification/dotnetBuildVerify');
  return staticFindings(files).find((f) => f.startLine === 27)!.fingerprint;
}

function inputFor(run: CommandRunner, overrides: Partial<Parameters<typeof verifyDotnetFix>[0]> = {}) {
  return {
    finding: { id: 'finding-27', fingerprint: fingerprintOfSearch(), ruleId: 'aise.csharp.sqli.tainted-sql-string', where: { file: 'Controllers/ProductsController.cs', startLine: 27, endLine: 27 } },
    remediation,
    sourceRoot,
    include: ['app'],
    projectDir: 'app',
    buildTarget: 'app/App.csproj',
    testTarget: 'app.Tests/App.Tests.csproj',
    securityTestFilter: 'FullyQualifiedName~EF_FromSqlRaw',
    env: { SPECTRA_EXPECT_SECURE: 'true' },
    run,
    tempRoot: sourceRoot,
    ...overrides,
  };
}

describe('applyGate', () => {
  const base = () => ({ ...remediation });
  it('applies SAFE_TO_AUTOFIX at LOW/MEDIUM without a person', () => {
    assert.deepEqual(applyGate({ ...base(), classification: 'SAFE_TO_AUTOFIX', compatibilityRisk: 'LOW' }, null), { ok: true });
    assert.deepEqual(applyGate({ ...base(), classification: 'SAFE_TO_AUTOFIX', compatibilityRisk: 'MEDIUM' }, null), { ok: true });
  });
  it('never applies HIGH risk or MANUAL_REMEDIATION, approver or not', () => {
    assert.equal(applyGate({ ...base(), classification: 'SAFE_TO_AUTOFIX', compatibilityRisk: 'HIGH' }, 'alice').ok, false);
    assert.equal(applyGate({ ...base(), classification: 'MANUAL_REMEDIATION', compatibilityRisk: 'LOW' }, 'alice').ok, false);
  });
  it('applies REVIEW_BEFORE_FIX only with a named approver', () => {
    assert.equal(applyGate({ ...base(), classification: 'REVIEW_BEFORE_FIX', compatibilityRisk: 'MEDIUM' }, null).ok, false);
    assert.deepEqual(applyGate({ ...base(), classification: 'REVIEW_BEFORE_FIX', compatibilityRisk: 'MEDIUM' }, 'alice'), { ok: true });
  });
});

describe('verifyDotnetFix with a scripted SDK', () => {
  it('resolves only when build, tests, re-check and regression all pass, and works in a copy', async () => {
    const { run, calls } = scriptedRunner({ baseline: BASE_TESTS, after: FIXED_TESTS });
    const report = await verifyDotnetFix(inputFor(run, { keepTempDir: true }));
    tempRoots.push(report.tempDir!);
    assert.equal(report.status, 'resolved', JSON.stringify(report.steps.map((s) => [s.kind, s.outcome, s.summary]), null, 1));
    assert.deepEqual(report.steps.map((s) => [s.kind, s.outcome]), [
      ['build', 'passed'],
      ['functional-test', 'passed'],
      ['security-recheck', 'passed'],
      ['security-recheck', 'passed'],
      ['regression', 'passed'],
      ['compare', 'passed'],
    ]);
    assert.equal(report.appliedTo, 'app/Controllers/ProductsController.cs');

    // The original was never written; the copy was, and bin/ was not copied.
    assert.equal(readFileSync(path.join(sourceRoot, 'app/Controllers/ProductsController.cs'), 'utf8'), files['Controllers/ProductsController.cs']);
    const copied = readFileSync(path.join(report.tempDir!, 'app/Controllers/ProductsController.cs'), 'utf8');
    assert.ok(copied.includes('FromSqlInterpolated($"SELECT * FROM Products WHERE Name = {name}")'));
    assert.throws(() => readFileSync(path.join(report.tempDir!, 'app/bin/junk.dll')));

    // Baseline tests ran before the fix, the full suite after it, then the filtered security tests without rebuilding.
    const tests = calls.filter((c) => c[1] === 'test');
    assert.equal(tests.length, 3);
    assert.ok(tests[0].some((a) => a.includes('baseline.trx')));
    assert.ok(tests[2].includes('--no-build') && tests[2].includes('--filter'));
    assert.ok(calls.every((c) => c[0] === 'dotnet'));

    const functional = report.steps[1];
    assert.deepEqual(functional.detail.regressions, []);
    assert.deepEqual(functional.detail.improvements, ['Lab.Tests.SqlInjectionTests.EF_FromSqlRaw_boolean_pair(twin: Vulnerable)']);
    const regression = report.steps[4];
    assert.equal((regression.detail.removed as unknown[]).length, 1, 'the fixed FromSqlRaw finding is gone');
    assert.equal((regression.detail.introduced as unknown[]).length, 0);
    assert.equal(regression.detail.baseline, 4, 'the other four SQLi findings in the file are the baseline');
  });

  it('is manual_verification_required, without touching anything, when the gate refuses', async () => {
    const { run, calls } = scriptedRunner({ baseline: BASE_TESTS, after: FIXED_TESTS });
    const manual = { ...remediation, classification: 'MANUAL_REMEDIATION' as const };
    const report = await verifyDotnetFix(inputFor(run, { remediation: manual }));
    assert.equal(report.status, 'manual_verification_required');
    assert.deepEqual(report.steps.map((s) => [s.kind, s.outcome]), [['build', 'skipped']]);
    assert.equal(calls.length, 0);

    const review = { ...remediation, classification: 'REVIEW_BEFORE_FIX' as const, compatibilityRisk: 'MEDIUM' as const };
    assert.equal((await verifyDotnetFix(inputFor(run, { remediation: review }))).status, 'manual_verification_required');
    assert.equal((await verifyDotnetFix(inputFor(run, { remediation: review, approvedBy: 'alice' }))).status, 'resolved');
    assert.equal((await verifyDotnetFix(inputFor(run, { remediation: { ...review, compatibilityRisk: 'HIGH' }, approvedBy: 'alice' }))).status, 'manual_verification_required');
  });

  it('fails closed when the source no longer matches the proposal', async () => {
    const { run } = scriptedRunner({ baseline: BASE_TESTS, after: FIXED_TESTS });
    const stale = { ...remediation, rollback: { ...remediation.rollback, originalSha256: 'f'.repeat(64) } };
    const report = await verifyDotnetFix(inputFor(run, { remediation: stale }));
    assert.equal(report.status, 'verification_failed');
    const build = report.steps.find((s) => s.kind === 'build')!;
    assert.equal(build.outcome, 'failed');
    assert.match(build.summary, /different version/);
  });

  it('a build failure is verification_failed with the compiler errors recorded', async () => {
    const { run } = scriptedRunner({ build: 1, baseline: BASE_TESTS, after: FIXED_TESTS });
    const report = await verifyDotnetFix(inputFor(run));
    assert.equal(report.status, 'verification_failed');
    const build = report.steps.find((s) => s.kind === 'build')!;
    assert.equal(build.outcome, 'failed');
    assert.deepEqual(build.detail.errors, ['Controllers/ProductsController.cs(27,9): error CS1002: ; expected']);
    assert.ok(!report.steps.some((s) => s.kind === 'functional-test'), 'nothing runs after a failed build');
  });

  it('a test that passed before the fix and fails after it is a regression, not a pass', async () => {
    const broken = FIXED_TESTS.map((t) => (t.name.includes('Search_returns_matching_product(twin: Vulnerable)') ? { ...t, outcome: 'Failed' } : t));
    const { run } = scriptedRunner({ baseline: BASE_TESTS, after: broken });
    const report = await verifyDotnetFix(inputFor(run));
    assert.equal(report.status, 'verification_failed');
    const functional = report.steps.find((s) => s.kind === 'functional-test')!;
    assert.equal(functional.outcome, 'failed');
    assert.deepEqual(functional.detail.regressions, ['Lab.Tests.FunctionalTests.Search_returns_matching_product(twin: Vulnerable)']);
  });

  it('security tests that still fail keep the finding unresolved', async () => {
    const { run } = scriptedRunner({ baseline: BASE_TESTS, after: FIXED_TESTS, filtered: { exit: 1, stdout: 'Failed! - Failed: 1, Passed: 3, Skipped: 0, Total: 4' } });
    const report = await verifyDotnetFix(inputFor(run));
    assert.equal(report.status, 'verification_failed');
    const recheck = report.steps.filter((s) => s.kind === 'security-recheck');
    assert.deepEqual(recheck.map((s) => s.outcome), ['passed', 'failed']);
  });

  it('a missing SDK is manual_verification_required, never a pass', async () => {
    const run: CommandRunner = async () => ({ exitCode: null, stdout: '', stderr: '', durationMs: 1, timedOut: false, spawnError: 'spawn dotnet ENOENT' });
    const report = await verifyDotnetFix(inputFor(run));
    assert.equal(report.status, 'manual_verification_required');
    assert.equal(report.steps[0].outcome, 'skipped');
  });

  it('without a test project the fix can be built and re-checked but never called resolved', async () => {
    const { run } = scriptedRunner({ baseline: BASE_TESTS, after: FIXED_TESTS });
    const report = await verifyDotnetFix(inputFor(run, { testTarget: undefined, securityTestFilter: undefined }));
    assert.equal(report.status, 'manual_verification_required');
    assert.deepEqual(report.steps.map((s) => [s.kind, s.outcome]), [
      ['build', 'passed'],
      ['functional-test', 'skipped'],
      ['security-recheck', 'passed'],
      ['regression', 'passed'],
      ['compare', 'failed'],
    ]);
  });
});

describe('result parsing', () => {
  it('reads TRX outcomes and decodes entities', () => {
    const parsed = parseTrx(trx([{ name: 'A.B(x: "q")', outcome: 'Passed' }, { name: 'A.C', outcome: 'Failed' }]));
    assert.deepEqual(parsed, [{ name: 'A.B(x: "q")', outcome: 'Passed' }, { name: 'A.C', outcome: 'Failed' }]);
  });
  it('compares runs test by test', () => {
    const c = compareTests(
      [{ name: 'a', outcome: 'Passed' }, { name: 'b', outcome: 'Failed' }, { name: 'c', outcome: 'Passed' }],
      [{ name: 'a', outcome: 'Failed' }, { name: 'b', outcome: 'Passed' }],
    );
    assert.deepEqual(c.regressions, ['a', 'c (missing after the fix)']);
    assert.deepEqual(c.improvements, ['b']);
  });
  it('reads the console totals', () => {
    assert.deepEqual(testCounts('Passed! - Failed: 0, Passed: 4, Skipped: 0, Total: 4, Duration: 1 s'), { total: 4, passed: 4, failed: 0 });
    assert.deepEqual(testCounts('nothing'), { total: 0, passed: 0, failed: 0 });
  });
});
