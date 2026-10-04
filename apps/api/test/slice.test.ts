/**
 * Section 20 joined up: runSlice takes a stored finding through confirm -> risk -> remediate -> fix in
 * a copy -> build -> test -> re-check -> regression -> compare, recording every step and moving the
 * state only through the state machine.
 *
 * The probe target is a loopback server that answers like the lab's concatenated query; the .NET SDK
 * is a scripted runner (the real SDK run is in dotnet-sqli-slice.test.ts). Every state the finding
 * shows at the end must be one it actually reached.
 */
import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, describe, test } from 'node:test';
import { closeDatabase, createTenant, dropTenant, prepareDatabase, type TestTenant } from './helpers/db';
import type { CommandRunner, TestOutcome } from '../src/verification/dotnetBuildVerify';

type Mods = {
  pg: typeof import('../src/db/pg');
  store: typeof import('../src/services/scan/store');
  pipeline: typeof import('../src/services/scan/pipeline');
  analyzers: typeof import('../src/analyzers');
  state: typeof import('../src/security-core/findingState');
  slice: typeof import('../src/verification/slice');
};

const LAB = path.resolve(__dirname, '../../../labs/DotNetSecurityLab/Vulnerable');

let m: Mods;
let tenant: TestTenant;
let projectId = '';
let files: Record<string, string>;
let registry: import('../src/analyzers').AnalyzerRegistry;
let sourceRoot: string;
let lab: Server;
let labUrl = '';
const findingAt: Record<number, string> = {};

const inTenant = <T>(fn: () => Promise<T>): Promise<T> => m.pg.withTenant(tenant.tenantId, tenant.userId, fn);

// ---------------------------------------------------------------- a stand-in for the Vulnerable twin
function vulnerableSearch(name: string): { status: number; rows: number } {
  const sql = `SELECT * FROM Products WHERE Name = '${name}'`;
  if (((sql.match(/'/g) ?? []).length) % 2 !== 0) return { status: 500, rows: 0 };
  if (/OR\s+'1'\s*=\s*'1'/.test(sql)) return { status: 200, rows: 5 };
  return { status: 200, rows: 0 };
}

function labServer(): Server {
  return createServer((req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1');
    if (!url.pathname.startsWith('/api/products/search')) {
      res.writeHead(404, { 'content-type': 'application/json' }).end('{}');
      return;
    }
    const { status, rows } = vulnerableSearch(url.searchParams.get('name') ?? '');
    const body = status >= 500 ? '{"error":"SQLite Error: unrecognized token"}' : JSON.stringify(Array.from({ length: rows }, (_, i) => ({ id: i + 1 })));
    res.writeHead(status, { 'content-type': 'application/json' }).end(body);
  });
}

// ---------------------------------------------------------------- a scripted .NET SDK
function trx(tests: TestOutcome[]): string {
  const results = tests.map((t, i) => `<UnitTestResult executionId="e${i}" testId="t${i}" testName="${t.name}" computerName="x" duration="00:00:00.01" outcome="${t.outcome}" testListId="l" />`).join('\n');
  return `<?xml version="1.0" encoding="utf-8"?>\n<TestRun id="r" xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">\n<Results>\n${results}\n</Results>\n</TestRun>\n`;
}

const BASE_TESTS: TestOutcome[] = [
  { name: 'Lab.Tests.FunctionalTests.Search_returns_matching_product', outcome: 'Passed' },
  { name: 'Lab.Tests.FunctionalTests.BySku_returns_product', outcome: 'Passed' },
  { name: 'Lab.Tests.SqlInjectionTests.EF_FromSqlRaw_boolean_pair', outcome: 'Failed' },
  { name: 'Lab.Tests.SqlInjectionTests.SqliteCommand_boolean_pair', outcome: 'Failed' },
];
const FIXED_TESTS: TestOutcome[] = BASE_TESTS.map((t) => ({ ...t, outcome: 'Passed' }));

function scriptedSdk(script: { build?: number; after?: TestOutcome[] } = {}): { run: CommandRunner; calls: string[][] } {
  const calls: string[][] = [];
  const run: CommandRunner = async (command, args) => {
    calls.push([command, ...args]);
    const ok = { exitCode: 0, stdout: '', stderr: '', durationMs: 3, timedOut: false };
    if (args[0] === 'build') return { ...ok, exitCode: script.build ?? 0, stdout: script.build ? 'Controllers/ProductsController.cs(36,9): error CS1002: ; expected' : 'Build succeeded.' };
    if (args[0] === 'test' && args.includes('--filter')) return { ...ok, stdout: 'Passed! - Failed: 0, Passed: 2, Skipped: 0, Total: 2' };
    if (args[0] === 'test') {
      const dir = args[args.indexOf('--results-directory') + 1];
      const name = /LogFileName=(.+)/.exec(args[args.indexOf('--logger') + 1])![1];
      mkdirSync(dir, { recursive: true });
      const set = name.startsWith('baseline') ? BASE_TESTS : script.after ?? FIXED_TESTS;
      writeFileSync(path.join(dir, name), trx(set));
      return { ...ok, exitCode: set.some((t) => t.outcome === 'Failed') ? 1 : 0 };
    }
    return { ...ok, exitCode: 1, spawnError: `unexpected command ${args.join(' ')}` };
  };
  return { run, calls };
}

function dotnetFor(run: CommandRunner) {
  return {
    sourceRoot,
    include: ['app'],
    projectDir: 'app',
    buildTarget: 'app/App.csproj',
    testTarget: 'app.Tests/App.Tests.csproj',
    securityTestFilter: 'FullyQualifiedName~SqlInjectionTests',
    env: { SPECTRA_EXPECT_SECURE: 'true' },
    run,
    tempRoot: sourceRoot,
  };
}

const scope = (baseUrl: string) => ({ baseUrl, authorizedBy: 'lab', maxRequests: 8, timeoutMs: 5000 });

before(async () => {
  await prepareDatabase();
  m = {
    pg: await import('../src/db/pg'),
    store: await import('../src/services/scan/store'),
    pipeline: await import('../src/services/scan/pipeline'),
    analyzers: await import('../src/analyzers'),
    state: await import('../src/security-core/findingState'),
    slice: await import('../src/verification/slice'),
  };
  tenant = await createTenant('slice');
  projectId = `p-${tenant.slug}`;
  const now = new Date().toISOString();
  await inTenant(() =>
    m.pg.exec(
      `INSERT INTO projects (id, tenant_id, name, source, delivery_mode, stack_backend, stack_frontend, default_branch, created_at, updated_at)
       VALUES ($1, $2, 'lab', 'github', 'git_pr', 'dotnet', 'angular', 'main', $3, $3)`,
      [projectId, tenant.tenantId, now]
    )
  );

  files = {
    'Controllers/ProductsController.cs': readFileSync(path.join(LAB, 'Controllers/ProductsController.cs'), 'utf8'),
    'Program.cs': readFileSync(path.join(LAB, 'Program.cs'), 'utf8'),
  };
  registry = m.analyzers.registerDefaultAnalyzers();
  await inTenant(() =>
    m.pipeline.runScan({ tenantId: tenant.tenantId, projectId, projectName: 'lab', commitSha: 'd'.repeat(40), trigger: 'push', prNumber: null, isDefaultBranch: true, files, actorUserId: tenant.userId, analyzers: registry })
  );
  const findings = await inTenant(() => m.store.listFindings(tenant.tenantId, { projectId }));
  for (const f of findings) if (f.ruleId.includes('sqli') && f.occurrence?.startLine) findingAt[f.occurrence.startLine] = f.id;
  for (const line of [27, 36, 60]) assert.ok(findingAt[line], `sqli finding at line ${line} (have ${Object.keys(findingAt).join(', ')})`);

  // The "repository" the verifier copies from: the same controller under a project directory, outside the workspace.
  sourceRoot = mkdtempSync(path.join(os.tmpdir(), 'spectra-slice-src-'));
  mkdirSync(path.join(sourceRoot, 'app', 'Controllers'), { recursive: true });
  writeFileSync(path.join(sourceRoot, 'app', 'Controllers', 'ProductsController.cs'), files['Controllers/ProductsController.cs']);
  writeFileSync(path.join(sourceRoot, 'app', 'Program.cs'), files['Program.cs']);

  lab = labServer();
  labUrl = await new Promise<string>((resolve) => lab.listen(0, '127.0.0.1', () => resolve(`http://127.0.0.1:${(lab.address() as { port: number }).port}`)));
});

after(async () => {
  await new Promise<void>((resolve) => (lab ? lab.close(() => resolve()) : resolve()));
  if (sourceRoot) rmSync(sourceRoot, { recursive: true, force: true });
  if (tenant) await dropTenant(tenant.tenantId);
  await closeDatabase();
});

describe('T-S20 runSlice on a stored finding', () => {
  test('the FromSqlRaw search finding goes all the way to resolved, with every step recorded', async () => {
    const findingId = findingAt[27];
    const { run, calls } = scriptedSdk();
    const report = await inTenant(() => m.slice.runSlice({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, files, probe: scope(labUrl), dotnet: dotnetFor(run), registry }));

    assert.equal(report.analyzer, 'sql-injection');
    assert.equal(report.from, 'evidence_collected');
    assert.equal(report.state, 'resolved');
    assert.equal(report.probes.length, 1);
    assert.equal(report.probes[0].outcome, 'confirmed');
    assert.equal(report.probes[0].scope.host, '127.0.0.1');
    assert.ok(report.risk && report.risk.score > 0, 'risk assessed');
    assert.equal(report.remediation?.classification, 'SAFE_TO_AUTOFIX');
    assert.equal(report.remediation?.compatibilityRisk, 'LOW');
    assert.equal(report.verification?.status, 'resolved');
    assert.deepEqual(
      report.verification!.steps.map((s) => [s.kind, s.outcome]),
      [['build', 'passed'], ['functional-test', 'passed'], ['security-recheck', 'passed'], ['security-recheck', 'passed'], ['regression', 'passed'], ['compare', 'passed']]
    );
    // The fix was applied to the copy the verifier made, never to the source it was given.
    assert.match(files['Controllers/ProductsController.cs'], /FromSqlRaw\(/);
    assert.match(readFileSync(path.join(sourceRoot, 'app', 'Controllers', 'ProductsController.cs'), 'utf8'), /FromSqlRaw\(/);
    assert.ok(calls.some((c) => c[1] === 'build') && calls.filter((c) => c[1] === 'test').length >= 3, 'build, baseline test, after test and filtered test were run');

    // The log is the state machine's path, in order.
    const moves = report.log.filter((l) => l.startsWith('State ')).map((l) => l.replace(/\.$/, ''));
    assert.deepEqual(moves, [
      'State evidence_collected -> safely_confirmed',
      'State safely_confirmed -> risk_assessed',
      'State risk_assessed -> remediation_generated',
      'State remediation_generated -> fixed',
      'State fixed -> rechecked',
      'State rechecked -> resolved',
    ]);

    // What the finding page reads afterwards agrees with the report.
    const stored = (await inTenant(() => m.store.getFinding(tenant.tenantId, findingId)))!;
    assert.equal(stored.lifecycleState, 'resolved');
    assert.equal(stored.status, 'fixed');
    assert.equal(stored.remediationClass, 'SAFE_TO_AUTOFIX');
    assert.equal(stored.compatRisk, 'LOW');
    assert.ok(stored.remediationProposal && (stored.remediationProposal as { strategyId?: string }).strategyId === 'ef-interpolated');
    const recorded = await inTenant(() => m.state.listVerifications(tenant.tenantId, findingId));
    assert.deepEqual(
      recorded.map((v) => v.kind).sort(),
      ['build', 'compare', 'functional-test', 'regression', 'safe-probe', 'security-recheck', 'security-recheck']
    );
    assert.ok(recorded.every((v) => v.nonDestructive), 'every recorded step is non-destructive');
    const proposals = await inTenant(() => m.state.listRemediationProposals(tenant.tenantId, findingId));
    assert.equal(proposals.length, 1);
    assert.equal(proposals[0].autoApplicable, true);
  });

  test('a build that fails after the fix leaves the finding at remediation_generated, not fixed', async () => {
    const findingId = findingAt[36];
    const { run } = scriptedSdk({ build: 1 });
    const report = await inTenant(() => m.slice.runSlice({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, files, probe: null, dotnet: dotnetFor(run), registry }));

    assert.equal(report.probes.length, 0);
    assert.ok(report.log.some((l) => l.includes('no authorised scope')), 'says why no probe was sent');
    assert.equal(report.remediation?.strategyId, 'ado-net-parameters');
    assert.equal(report.verification?.status, 'verification_failed');
    assert.deepEqual(report.verification!.steps.map((s) => [s.kind, s.outcome]), [['build', 'failed']]);
    assert.match(report.verification!.steps[0].summary + JSON.stringify(report.verification!.steps[0].detail), /CS\d+/);
    assert.equal(report.state, 'remediation_generated');
    assert.ok(report.log.some((l) => l.includes('must not be applied')));

    const stored = (await inTenant(() => m.store.getFinding(tenant.tenantId, findingId)))!;
    assert.equal(stored.lifecycleState, 'remediation_generated');
    assert.notEqual(stored.status, 'fixed');
    const recorded = await inTenant(() => m.state.listVerifications(tenant.tenantId, findingId));
    assert.deepEqual(recorded.map((v) => [v.kind, v.outcome]), [['build', 'failed']]);
  });

  test('a MANUAL_REMEDIATION proposal is never applied: the finding asks for a person', async () => {
    const findingId = findingAt[60];
    const { run, calls } = scriptedSdk();
    const report = await inTenant(() => m.slice.runSlice({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, files, probe: null, dotnet: dotnetFor(run), registry }));

    assert.equal(report.remediation?.classification, 'MANUAL_REMEDIATION');
    assert.equal(report.verification, null);
    assert.equal(calls.length, 0, 'the SDK was not invoked');
    assert.equal(report.state, 'manual_verification_required');
    assert.ok(report.log.some((l) => l.includes('never applied by the engine')));
    const stored = (await inTenant(() => m.store.getFinding(tenant.tenantId, findingId)))!;
    assert.equal(stored.lifecycleState, 'manual_verification_required');
  });

  test('a probe target outside the authorised scope is refused and the finding is not confirmed', async () => {
    const findingId = findingAt[52];
    assert.ok(findingId, 'the Dapper finding exists');
    const report = await inTenant(() => m.slice.runSlice({ tenantId: tenant.tenantId, userId: tenant.userId, findingId, files, probe: scope('http://lab.example.org'), dotnet: null, registry }));

    assert.equal(report.probes.length, 1);
    assert.equal(report.probes[0].outcome, 'skipped');
    assert.match(report.probes[0].summary, /not in the authorised scope/);
    assert.ok(!report.log.some((l) => l.includes('-> safely_confirmed')), 'no confirmation from a refused probe');
    assert.equal(report.state, 'remediation_generated');
    assert.ok(report.log.some((l) => l.includes('No post-fix run')));
    const recorded = await inTenant(() => m.state.listVerifications(tenant.tenantId, findingId));
    assert.deepEqual(recorded.map((v) => [v.kind, v.outcome]), [['safe-probe', 'skipped']]);
  });

  test('an unknown finding is an error, not a report', async () => {
    await assert.rejects(inTenant(() => m.slice.runSlice({ tenantId: tenant.tenantId, findingId: 'nope', files, registry })), /not found/);
  });
});
